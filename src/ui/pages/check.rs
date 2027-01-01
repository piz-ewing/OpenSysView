use crate::messages::tr;
use crate::ui::toast::ToastMessage;
use cpui::t;
use cpui::{Sizing, Style, Ui};
use std::sync::Arc;

use crate::app::App;
use crate::services::background::OneShotPoll;
use crate::services::system::{self, CollectProgress};
use crate::ui::{nav_sidebar, page_tabs};

impl App {
    pub fn utilities_page(&mut self, ui: &mut Ui<'_>) {
        let tabs = self.data.layout.utilities.west_tabs.clone();
        let labels: Vec<String> = tabs.iter().map(|t| t.label.clone()).collect();
        let surface = crate::ui::theme::page_surface(ui.theme());
        ui.row().w_fill().h_fill().gap(0).children(|ui| {
            let previous = self.util_tab.min(labels.len().saturating_sub(1));
            let mut current = previous;
            nav_sidebar(ui, &mut current, &labels);
            if current != previous {
                self.admin_hint.reset_latch();
            }
            self.util_tab = current;
            ui.column()
                .w_fill()
                .h_fill()
                .gap(8)
                .p(10)
                .bg(surface)
                .children(|ui| {
                    crate::ui::theme::paint_page_background(ui, &mut self.icons);
                    match self.util_tab {
                        0 => self.logs_pane(ui),
                        _ => self.collect_pane(ui),
                    }
                });
        });
    }

    fn logs_pane(&mut self, ui: &mut Ui<'_>) {
        let hosts = [
            "table-logBsod",
            "table-logSystem",
            "table-logSecurity",
            "table-logProgram",
        ];
        let keys = ["logBsod", "logSystem", "logSecurity", "logProgram"];
        let labels: Vec<String> = ["蓝屏日志", "系统日志", "安全日志", "程序日志"]
            .iter()
            .map(|s| tr(s).into_owned())
            .collect();
        const LOG_TAB_SCOPES: [&str; 4] = [
            "log_tab_bsod",
            "log_tab_system",
            "log_tab_security",
            "log_tab_program",
        ];
        let mut cur = self.util_log_tab.min(3);
        page_tabs(ui, &mut cur, &labels);
        self.select_util_log_tab(cur);
        if self.last_refreshed_log != Some(cur) {
            self.last_refreshed_log = Some(cur);
            self.with_auto_refresh(LOG_TAB_SCOPES[cur], |app| app.refresh_log_table(cur));
        }
        ui.separator();
        ui.text(t!("tip_double_click_a_log_row_to_view_details"))
            .muted()
            .text_sm();
        self.table_pane(ui, hosts[cur], keys[cur], true);
    }

    fn select_util_log_tab(&mut self, tab: usize) {
        if self.util_log_tab != tab {
            self.util_log_tab = tab;
            // Each log tab has its own passive refresh source; switching tabs is a new
            // user navigation, so a previous admin-required failure may pulse the shield again.
            self.admin_hint.reset_latch();
        }
    }

    pub(crate) fn poll_collect_job(&mut self) {
        if self.collect_job.is_some() {
            let (updated_rows, progress_revision, progress_done, progress_total) = {
                let progress = self
                    .collect_progress
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let updated_rows = (progress.revision != self.collect_progress_revision)
                    .then(|| progress.rows.clone());
                (
                    updated_rows,
                    progress.revision,
                    progress.done,
                    (progress.total > 0).then_some(progress.total),
                )
            };
            if let Some(rows) = updated_rows {
                self.collect_results = Arc::new(rows);
                self.collect_progress_revision = progress_revision;
            }
            self.collect_done = progress_done;
            if let Some(total) = progress_total {
                self.collect_total = total;
            }
        }
        let Some(poll) = crate::services::background::poll_slot(&mut self.collect_job) else {
            return;
        };
        match poll {
            OneShotPoll::Ready(outcome) => self.finish_collect_outcome(outcome),
            OneShotPoll::Failed => {
                log::warn!("系统检测数据收集失败");
                self.notify_toast(Some(ToastMessage::error(t!("collection_failed").to_string())));
            }
            OneShotPoll::Pending => {}
        }
    }

    fn finish_collect_outcome(&mut self, outcome: system::CollectOutcome) {
        self.collect_results = Arc::clone(&outcome.rows);
        self.collect_total = self.collect_results.len();
        self.collect_done = self.collect_results.len();
        self.collect_outcome = Some(outcome);
        self.notify_toast(Some(ToastMessage::info(
            t!("data_collection_finished").to_string(),
        )));
    }

    fn collect_pane(&mut self, ui: &mut Ui<'_>) {
        self.poll_collect_job();
        if !self.collect_history_loaded {
            self.collect_history = Arc::new(system::scan_report_history());
            self.collect_history_loaded = true;
        }
        let groups = Arc::clone(&self.data.defaults.collect_tree);
        if self.collect_expanded.len() != groups.len() {
            self.collect_expanded = vec![true; groups.len()];
        }
        let surface = ui.theme().surface;
        let border = ui.theme().border;
        let collecting = self.collect_job.is_some();
        let mut start = false;
        let mut stop = false;
        let mut options_changed = false;
        let mut export_request: Option<&'static str> = None;
        ui.row().w_fill().h_fill().gap(8).children(|ui| {
            ui.column().w(300.0).h_fill().gap(6).children(|ui| {
                ui.text(t!("data_categories")).font_semibold();
                ui.container(
                    Style::column()
                        .w_fill()
                        .h_fill()
                        .p(6)
                        .bg(surface)
                        .border(1.0, border),
                )
                .disabled(collecting)
                .children(|ui| {
                    let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
                        for (gi, group) in groups.iter().enumerate() {
                            let mut checked = self
                                .collect_checked
                                .get(gi)
                                .cloned()
                                .unwrap_or_else(|| vec![false; group.items.len()]);
                            let expanded = self.collect_expanded.get(gi).copied().unwrap_or(true);
                            let mut toggle = false;
                            ui.row().w_fill().gap(2).items_center().children(|ui| {
                                let arrow = if expanded { "▾" } else { "▸" };
                                if ui.button(arrow).ghost().small().clicked() {
                                    toggle = true;
                                }
                                let mut group_checked = checked.iter().any(|value| *value);
                                if ui.checkbox(&mut group_checked, "").changed() {
                                    for value in checked.iter_mut() {
                                        *value = group_checked;
                                    }
                                    options_changed = true;
                                }
                                ui.text(tr(&group.name)).font_semibold();
                            });
                            if toggle {
                                if let Some(state) = self.collect_expanded.get_mut(gi) {
                                    *state = !expanded;
                                }
                            }
                            if expanded {
                                for (ii, item) in group.items.iter().enumerate() {
                                    let mut value = checked.get(ii).copied().unwrap_or(false);
                                    ui.row().w_fill().items_center().pl(44.0).children(|ui| {
                                        let mut response = ui.checkbox(&mut value, tr(&item.name));
                                        if item.name == "进程列表（平铺）" {
                                            response = response
                                                .tooltip(t!("collection_process_list_hint"));
                                        }
                                        if response.changed() {
                                            if let Some(slot) = checked.get_mut(ii) {
                                                *slot = value;
                                            }
                                            options_changed = true;
                                        }
                                    });
                                }
                            }
                            self.collect_checked[gi] = checked;
                        }
                    });
                    self.sync_scroll_position(ui, "scroll:collect-tree", &scroll);
                });
                ui.row()
                    .w_fill()
                    .gap(8)
                    .disabled(collecting)
                    .children(|ui| {
                        if ui.button(t!("select_all")).w_fill().clicked() {
                            for group in self.collect_checked.iter_mut() {
                                for value in group.iter_mut() {
                                    *value = true;
                                }
                            }
                            options_changed = true;
                        }
                        if ui.button(t!("invert_selection")).w_fill().clicked() {
                            for group in self.collect_checked.iter_mut() {
                                for value in group.iter_mut() {
                                    *value = !*value;
                                }
                            }
                            options_changed = true;
                        }
                    });
                if collecting {
                    if ui
                        .button(t!("stop_collection"))
                        .w_fill()
                        .variant(cpui::ButtonVariant::Secondary)
                        .clicked()
                    {
                        stop = true;
                    }
                } else if ui
                    .button(t!("start_collection"))
                    .w_fill()
                    .primary()
                    .clicked()
                {
                    start = true;
                }
            });
            ui.column().w_fill().h_fill().gap(6).children(|ui| {
                ui.column().w_fill().h(330.0).gap(0).children(|ui| {
                    self.collect_results_table(ui);
                });
                let saved_line = self
                    .collect_saved_path
                    .as_ref()
                    .map(|path| format!("{}: {path}", t!("report_saved")))
                    .unwrap_or_default();
                ui.text(saved_line);
                ui.row().w_fill().gap(8).children(|ui| {
                    if ui.button(t!("export_html")).w_fill().clicked() {
                        export_request = Some("html");
                    }
                    if ui.button(t!("export_txt")).w_fill().clicked() {
                        export_request = Some("txt");
                    }
                    if ui.button(t!("export_json")).w_fill().clicked() {
                        export_request = Some("json");
                    }
                });
                if let Some(kind) = export_request {
                    if self.collect_outcome.is_none() {
                        log::warn!("请先开始收集");
                        self.notify_toast(Some(ToastMessage::warn(t!("start_collection_first").to_string())));
                    } else {
                        self.collect_export_kind = Some(kind.to_owned());
                        let stamp = system::timestamp();
                        let (filter_name, extension, file_name) = match kind {
                            "html" => ("HTML", "html", format!("OpenSysView-Report-{stamp}.html")),
                            "txt" => ("TXT", "txt", format!("OpenSysView-Report-{stamp}.txt")),
                            _ => ("JSON", "json", format!("OpenSysView-Report-{stamp}.json")),
                        };
                        ui.show_file_dialog(
                            "collect-export",
                            cpui::FileDialog::save_file()
                                .title(t!("export_data").to_string())
                                .filter(filter_name, &[extension])
                                .file_name(file_name),
                        );
                    }
                }
                let done = self.collect_done;
                let selected: usize = self
                    .collect_checked
                    .iter()
                    .map(|group| group.iter().filter(|value| **value).count())
                    .sum();
                let total = if self.collect_total > 0 {
                    self.collect_total
                } else {
                    selected
                };
                let fraction = if total > 0 {
                    (done as f64 / total as f64).clamp(0.0, 1.0) as f32
                } else {
                    0.0
                };
                ui.text(t!("report_history_double_click_to_open"))
                    .font_semibold();
                ui.column().w_fill().h_fill().gap(0).children(|ui| {
                    self.collect_history_table(ui);
                });
                ui.row().w_fill().gap(8).items_center().children(|ui| {
                    crate::ui::controls::progress::progress_bar(ui, fraction, Sizing::FILL, 8.0);
                    crate::ui::controls::progress::progress_percent(ui, fraction);
                });
            });
        });
        if options_changed {
            self.save_config();
        }
        if stop {
            if let Some(job) = self.collect_job.take() {
                drop(job);
                let (rows, done) = {
                    let progress = self
                        .collect_progress
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    (progress.rows.clone(), progress.done)
                };
                self.collect_done = done;
                let stopped = t!("collection_stopped").to_string();
                let collecting = t!("collection_collecting").to_string();
                let rows: Vec<Vec<String>> = rows
                    .into_iter()
                    .map(|mut row| {
                        if row.get(3).is_some_and(|status| *status == collecting) {
                            row[3] = stopped.clone();
                        }
                        row
                    })
                    .collect();
                if self.collect_results.as_slice() != rows.as_slice() {
                    self.collect_results = Arc::new(rows);
                }
                log::info!("已停止系统检测数据收集");
                self.notify_toast(Some(ToastMessage::info(t!("collection_stopped").to_string())));
            }
        }
        if start {
            let selected: Vec<(String, Vec<String>)> = groups
                .iter()
                .enumerate()
                .filter_map(|(gi, group)| {
                    let items: Vec<String> = group
                        .items
                        .iter()
                        .enumerate()
                        .filter(|(ii, _)| {
                            self.collect_checked
                                .get(gi)
                                .and_then(|checks| checks.get(*ii))
                                .copied()
                                .unwrap_or(false)
                        })
                        .map(|(_, item)| item.name.clone())
                        .collect();
                    (!items.is_empty()).then(|| (group.name.clone(), items))
                })
                .collect();
            if selected.is_empty() {
                log::warn!("请先勾选要收集的数据类别");
                self.notify_toast(Some(ToastMessage::warn(
                    t!("select_data_categories_first").to_string(),
                )));
            } else if self.collect_job.is_some() {
                log::info!("系统检测数据收集已在进行中");
            } else {
                let total: usize = selected.iter().map(|(_, items)| items.len()).sum();
                let initial_rows = system::initial_collect_rows(&selected);
                self.collect_total = total;
                self.collect_done = 0;
                self.collect_results = Arc::new(initial_rows.clone());
                self.collect_outcome = None;
                self.collect_saved_path = None;
                self.collect_progress = Arc::new(std::sync::Mutex::new(CollectProgress {
                    rows: initial_rows,
                    done: 0,
                    total,
                    revision: 0,
                }));
                self.collect_progress_revision = 0;
                let progress = Arc::clone(&self.collect_progress);
                let processes = (!self.processes.is_empty()).then(|| self.processes.clone());
                let request = crate::application::check::SystemCheckCollectRequest {
                    selected,
                    progress,
                    processes,
                    origin: Some(crate::application::operation::UiOrigin {
                        page: "check",
                        entry: "collect",
                    }),
                };
                let _ = self.execute_user(Ok(request));
                self.notify_toast(Some(ToastMessage::info(t!("collecting_data").to_string())));
            }
        }
    }

    pub(crate) fn finish_collect_export(&mut self, kind: &str, path: &std::path::Path) {
        let content = match self.collect_outcome.as_ref() {
            Some(outcome) => match kind {
                "html" => outcome.html_report(),
                "txt" => outcome.text_report(),
                _ => outcome.json_report(),
            },
            None => {
                log::warn!("请先开始收集");
                self.notify_toast(Some(ToastMessage::warn(t!("start_collection_first").to_string())));
                return;
            }
        };
        let request =
            crate::application::check::WriteTextFileRequest::new(path.to_path_buf(), content)
                .with_origin(crate::application::operation::UiOrigin {
                    page: "check",
                    entry: "export_report",
                });
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn open_collect_result_detail(&mut self, ui: &mut Ui<'_>, cells: &[String]) {
        let label = cells.first().map(String::as_str).unwrap_or("").trim();
        let def_headers: Vec<String> = self
            .data
            .tables
            .get("collectResults")
            .map(|def| def.cols.iter().map(|col| tr(&col.t).into_owned()).collect())
            .unwrap_or_else(|| vec![t!("details").to_string()]);
        let Some(detail) = self.collect_outcome.as_ref().and_then(|outcome| {
            outcome
                .details
                .iter()
                .find(|detail| format!("{} / {}", tr(&detail.category), tr(&detail.item)) == label)
        }) else {
            let headers = if def_headers.is_empty() {
                vec![t!("details").to_string()]
            } else {
                def_headers
            };
            let title = crate::ui::windows::detail_window_title("", &headers, cells);
            let table = crate::app::App::row_detail_table(&headers, cells);
            self.open_row_detail(ui, &title, table);
            return;
        };
        let column_names: Vec<String> = detail
            .table
            .columns
            .iter()
            .map(|column| tr(column).into_owned())
            .collect();
        let mut table = crate::domain::process_details::DetailTable::new(&[], &[]);
        table.columns = if column_names.is_empty() {
            vec![
                (t!("name").to_string(), 180.0),
                (t!("value").to_string(), 420.0),
            ]
        } else {
            column_names
                .iter()
                .map(|column| (column.clone(), 200.0))
                .collect()
        };
        table.rows = detail.table.rows.clone();
        table.depths = vec![0; table.rows.len()];
        table.row_classes = vec![None; table.rows.len()];
        if let Some(error) = &detail.error {
            let presented = crate::application::presenter::present_error(error);
            let message = crate::application::presenter::format_message(&presented);
            let mut row = vec![String::new(); table.columns.len()];
            row[0] = t!("error").to_string();
            if row.len() > 1 {
                row[1] = message;
            } else {
                table.columns.push((t!("details").to_string(), 420.0));
                row.push(message);
            }
            table.push_row(0, row, Some("row-status-failed"));
        }
        let headers: Vec<String> = table.columns.iter().map(|(name, _)| name.clone()).collect();
        let source = t!("system_check_report").to_string();
        let title = crate::ui::windows::detail_window_title(&source, &headers, cells);
        self.open_row_detail(ui, &title, table);
    }

    fn collect_results_table(&mut self, ui: &mut Ui<'_>) {
        let Some(def) = self.data.tables.get("collectResults").cloned() else {
            return;
        };
        let rows = Arc::clone(&self.collect_results);
        let version = Arc::as_ptr(&rows) as usize as u64;
        let row_class = match self.collect_results_row_class.as_ref() {
            Some((cached_version, classes)) if *cached_version == version => Arc::clone(classes),
            _ => {
                let collecting = t!("collection_collecting").to_string();
                let succeeded = t!("succeeded").to_string();
                let stopped = t!("collection_stopped").to_string();
                let mut map = serde_json::Map::new();
                for (index, row) in rows.iter().enumerate() {
                    let status = row.get(3).map(String::as_str).unwrap_or("");
                    let class = if status == collecting {
                        "row-status-collecting"
                    } else if status == succeeded {
                        "row-status-ok"
                    } else if status == stopped {
                        "row-status-stopped"
                    } else {
                        "row-status-failed"
                    };
                    map.insert(
                        index.to_string(),
                        serde_json::Value::String(class.to_owned()),
                    );
                }
                let classes = Arc::new(serde_json::Value::Object(map));
                self.collect_results_row_class = Some((version, Arc::clone(&classes)));
                classes
            }
        };
        self.table_pane_dynamic_with_classes(
            ui,
            "collect-results",
            def.as_ref(),
            rows.as_slice(),
            version,
            Some(row_class.as_ref()),
            false,
        );
    }

    fn collect_history_table(&mut self, ui: &mut Ui<'_>) {
        let Some(def) = self.data.tables.get("reportHistory").cloned() else {
            return;
        };
        let rows = Arc::clone(&self.collect_history);
        let mut selected = self.collect_history_selected;
        let result = self.render_flat_table(
            ui,
            "collect-history",
            &def.cols,
            rows.as_slice(),
            None,
            true,
            23.0,
            &mut selected,
            None,
        );
        self.collect_history_selected = selected;
        if let Some(index) = result.activated
            && let Some(row) = rows.get(index)
            && let Some(path) = row.get(3)
        {
            let request = crate::application::shell::OpenShellRequest::new(
                crate::application::shell::ShellOpenTarget::File(path.to_owned()),
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "check",
                entry: "open_report",
            });
            let _ = self.execute_user(Ok(request));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::operation::PassiveOrigin;
    use std::time::{Duration, Instant};

    #[test]
    fn switching_log_tab_releases_admin_hint_latch() {
        let t0 = Instant::now();
        let mut app = App::default();
        app.util_log_tab = 2;
        let origin = PassiveOrigin::AutoRefresh {
            scope: "log_tab_security".to_owned(),
        };
        assert!(app.admin_hint.note(origin.clone(), t0));
        assert!(
            !app.admin_hint
                .note(origin.clone(), t0 + Duration::from_millis(100))
        );
        assert!(
            app.admin_hint
                .tick(t0 + Duration::from_millis(300))
                .is_some()
        );

        // Switching tabs mid-pulse releases the latch and lets the new view restart the pulse.
        app.select_util_log_tab(3);
        assert!(
            app.admin_hint.note(origin, t0 + Duration::from_millis(300)),
            "switching log tabs mid-pulse must restart the hint immediately"
        );
        assert!(
            app.admin_hint
                .tick(t0 + Duration::from_millis(1500))
                .is_none()
        );
    }
}
