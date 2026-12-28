use crate::ui::toast::ToastMessage;
use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};

use crate::messages::tr;
use cpui::t;
use cpui::{FileDialog, IconName, Sort, Style, TableColumn, Ui};
use std::path::PathBuf;
use std::time::Instant;

use crate::app::App;
use crate::data::Col;
use crate::domain::process::{self as proc_domain, ProcRow, RowHighlight};
use crate::domain::validation::ActionParams;

use crate::services::config::AppConfig;
use crate::ui::controls::menu;
use crate::ui::controls::table::{
    TABLE_HORIZONTAL_PADDING, TableMenuContext, clamped_tree_indent, selection_over, sort_dir,
    table_content_width,
};
use crate::windows::process::process_ops::{
    process_path, restart_process, resume_process, sanitize_file_stem, suspend_process,
};

/// Logical height of a process row at text scale 1.
const PROC_ROW_HEIGHT: f32 = 24.0;

/// Actual row height after cpui applies the system text scale, matching the table's own
/// `row_height` conversion so cell content spans the whole row.
fn proc_row_height(ui: &Ui<'_>) -> f32 {
    let theme = ui.theme();
    let mut probe = theme.with_text_scale(1.0);
    probe.row_height = PROC_ROW_HEIGHT;
    probe.with_text_scale(theme.text_scale).row_height
}

fn fill_process_row_range(set: &mut BTreeSet<usize>, a: usize, b: usize) {
    set.clear();
    let (start, end) = if a <= b { (a, b) } else { (b, a) };
    set.extend(start..=end);
}

fn build_process_view(
    processes: &[proc_domain::ProcessNode],
    expanded: &HashSet<String>,
    icons: &mut crate::ui::icons::Icons,
    key: &proc_domain::ProcessViewKey,
) -> proc_domain::ProcessView {
    let filtered_tree;
    let tree_nodes: &[proc_domain::ProcessNode] = if key.hide_system {
        filtered_tree = proc_domain::without_system_processes(processes);
        &filtered_tree
    } else {
        processes
    };
    let mut rows = if let Some((column, dir)) = key.sort {
        proc_domain::sorted_rows(
            tree_nodes,
            &key.query,
            key.filter_type,
            key.regex,
            key.tree,
            (column, dir),
        )
    } else {
        proc_domain::visible_rows(
            tree_nodes,
            expanded,
            &key.query,
            key.filter_type,
            key.regex,
            key.tree,
        )
    };
    let own_pid = std::process::id();
    let mut base_highlights = Vec::with_capacity(rows.len());
    for row in &mut rows {
        let base = if row.pid == own_pid {
            RowHighlight::Current
        } else if row.suspended {
            RowHighlight::Suspended
        } else {
            let path = row
                .cells
                .get(proc_domain::PROC_COL_PATH)
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            let path_known = !path.is_empty() && path != "-";
            let company = row
                .cells
                .get(proc_domain::PROC_COL_COMPANY)
                .map(String::as_str)
                .unwrap_or("")
                .trim();
            if path_known && !company.to_ascii_lowercase().contains("microsoft") {
                RowHighlight::NonMicrosoft
            } else {
                RowHighlight::None
            }
        };
        row.highlight = base;
        base_highlights.push(base);
        if row.icon.is_none() {
            let fallback = if row.pid == 0
                || row.pid == 4
                || !row
                    .cells
                    .get(proc_domain::PROC_COL_PATH)
                    .is_some_and(|path| path.trim().is_empty() || path == "-")
            {
                "procs/app.png"
            } else {
                "procs/folder.png"
            };
            row.icon = icons.get(fallback);
        }
    }
    proc_domain::ProcessView {
        rows,
        base_highlights,
    }
}

impl App {
    fn open_proc_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        label: &str,
        row: Option<&ProcRow>,
        hovered_col: usize,
        all_rows: &[ProcRow],
    ) {
        let canonical = crate::ui::controls::menu::canonical_action_label(label);
        let label = canonical.as_str();
        let pid = row.map(|r| r.pid).unwrap_or(0);
        let name = row.map(|r| r.name.clone()).unwrap_or_default();
        let cells = row.map(|r| r.cells.clone()).unwrap_or_default();
        let row_path = cells
            .get(proc_domain::PROC_COL_PATH)
            .cloned()
            .filter(|path| !path.trim().is_empty() && path != "-")
            .or_else(|| process_path(pid).ok())
            .unwrap_or_default();
        let row_check = if crate::domain::validation::action_independent_of_row(label) {
            Ok(())
        } else {
            ActionParams::new(&cells).require_any()
        };
        if !self.ui_guard(label, row_check) {
            return;
        }
        match label {
            "属性" => self.open_properties(ui, pid, &name, self.last_property_tab.min(12)),
            "查看线程" => self.open_properties(ui, pid, &name, 1),
            "查看模块" => self.open_properties(ui, pid, &name, 2),
            "查看句柄" => self.open_properties(ui, pid, &name, 3),
            "查看内存" => self.open_properties(ui, pid, &name, 4),
            "搜索内存" => {
                self.k_search_pid_list = pid.to_string();
                self.k_search_all = false;
                self.k_search_mode = 0;
                self.open_kernel_pane("memory", "search");
            }
            "内存扫描" => self.open_properties(ui, pid, &name, 11),
            "查看PEB" => self.open_properties(ui, pid, &name, 10),
            "查看环境变量" => self.open_properties(ui, pid, &name, 8),
            "查看安全" => self.open_properties(ui, pid, &name, 7),
            "查看网络连接" => self.open_properties(ui, pid, &name, 5),
            "查看窗口列表" => self.open_properties(ui, pid, &name, 6),
            "查看内核回调表" => self.open_properties(ui, pid, &name, 9),
            "校验签名" => {
                if row_path.trim().is_empty() || row_path == "-" {
                    self.toast = Some(ToastMessage::error(
                        t!("cannot_obtain_process_path").to_string(),
                    ));
                    return;
                }
                let create_time = proc_domain::find_process_by_pid(&self.processes, pid)
                    .and_then(|process| process.create_time);
                let request = crate::application::process::ProcessSignatureVerifyRequest::new(
                    vec![proc_domain::ProcessSignatureTarget {
                        pid,
                        create_time,
                        path: row_path,
                    }],
                    true,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process",
                    entry: "verify_signature",
                });
                let _ = self.execute_user(Ok(request));
            }
            "校验所有签名" => {
                let mut targets = Vec::new();
                proc_domain::collect_signature_targets(&self.processes, &mut targets);
                if targets.is_empty() {
                    self.toast = Some(ToastMessage::warn(
                        t!("cannot_obtain_process_path").to_string(),
                    ));
                    return;
                }
                let request =
                    crate::application::process::ProcessSignatureVerifyRequest::new(targets, false)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "process",
                            entry: "verify_all_signatures",
                        });
                let _ = self.execute_user(Ok(request));
            }
            "查看服务" => {
                self.navigate_to_page(1);
                self.kernel_tab = 12;
                if self.kernel_north.len() > 12 {
                    self.kernel_north[12] = 2;
                }
                self.toast = Some(ToastMessage::info(t!("switched_to_services").to_string()));
            }
            "定位到资源管理器" => {
                let check = if row_path.trim().is_empty() {
                    Err(crate::application::error::ValidationError::message(
                        "缺少进程路径",
                    ))
                } else {
                    Ok(())
                };
                if !self.ui_guard(label, check) {
                    return;
                }
                let request = crate::application::shell::OpenShellRequest::new(
                    crate::application::shell::ShellOpenTarget::Explorer(row_path.clone()),
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process",
                    entry: "context_menu",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name}",
                        t!("located_in_explorer")
                    )));
                }
            }
            "搜索模块/句柄" => self.open_mod_search(ui),
            "复制单格" => {
                ui.copy_text(
                    cells
                        .get(hovered_col)
                        .or_else(|| cells.first())
                        .cloned()
                        .unwrap_or_default(),
                );
                self.toast = Some(ToastMessage::info(t!("cell_copied").to_string()));
            }
            "复制选中行" => {
                let visible = crate::ui::controls::table::visible_column_sources(
                    self,
                    "process",
                    cells.len(),
                );
                let text = visible
                    .iter()
                    .filter_map(|&source| cells.get(source))
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join("\t");
                ui.copy_text(text);
                self.toast = Some(ToastMessage::info(t!("selected_row_copied").to_string()));
            }
            "复制全部数据" => {
                let visible = crate::ui::controls::table::visible_column_sources(
                    self,
                    "process",
                    cells.len(),
                );
                let text = all_rows
                    .iter()
                    .map(|row| {
                        visible
                            .iter()
                            .filter_map(|&source| row.cells.get(source))
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .join("\t")
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.copy_text(text);
                self.toast = Some(ToastMessage::info(t!("copied_to_clipboard").to_string()));
            }
            "结束进程" => {
                let request = crate::application::process::ProcessTerminateRequest::new(pid)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "process",
                        entry: "context_menu",
                    });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Terminated process");
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name} ({pid})",
                        t!("process_terminated")
                    )));
                    if let Some(service) = &self.proc_service {
                        service.refresh();
                    }
                }
            }
            "结束进程树" => {
                let mut targets = proc_domain::descendant_pids(&self.processes, pid);
                targets.push(pid);
                let mut succeeded = 0usize;
                for target in targets {
                    let request = crate::application::process::ProcessTerminateRequest::new(target)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "process",
                            entry: "terminate_tree",
                        });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        succeeded += 1;
                    }
                }
                if succeeded > 0 {
                    log::info!("Terminated process tree");
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name} ({pid}) x{succeeded}",
                        t!("process_tree_terminated")
                    )));
                    if let Some(service) = &self.proc_service {
                        service.refresh();
                    }
                }
            }
            "挂起进程" => match suspend_process(pid) {
                Ok(count) => {
                    log::info!("Suspended");
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name} ({count} {})",
                        t!("process_suspended"),
                        t!("threads")
                    )));
                }
                Err(error) => {
                    log::error!("Failed to suspend: {error}");
                    self.toast = Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("failed_to_suspend_process")
                    )));
                }
            },
            "恢复进程" => match resume_process(pid) {
                Ok(count) => {
                    log::info!("Resumed");
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name} ({count} {})",
                        t!("process_resumed"),
                        t!("threads")
                    )));
                }
                Err(error) => {
                    log::error!("Failed to resume: {error}");
                    self.toast = Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("failed_to_resume_process")
                    )));
                }
            },
            "重启进程" => match restart_process(pid) {
                Ok(()) => {
                    log::info!("Restarted process");
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name}",
                        t!("process_restarted")
                    )));
                }
                Err(error) => {
                    log::error!("Failed to restart: {error}");
                    self.toast = Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("failed_to_restart_process")
                    )));
                }
            },
            "刷新" => {
                self.invalidate_process_signature_auto();
                if let Some(service) = &self.proc_service {
                    service.refresh();
                }
            }
            "不显示系统进程" => {
                self.proc_hide_system = !self.proc_hide_system;
                self.proc_selected = None;
                self.proc_selected_id = None;
                self.proc_selection_ids.clear();
                self.proc_selected_info = None;
                self.save_config();
                self.toast = Some(ToastMessage::info(
                    t!(if self.proc_hide_system {
                        "system_processes_hidden"
                    } else {
                        "system_processes_shown"
                    })
                    .to_string(),
                ));
            }
            "选择进程(PID)" => {
                let title = t!("select_process_pid").to_string();
                self.open_page_dialog(
                    ui,
                    title,
                    crate::ui::windows::PageDialog::SelectPid {
                        pid_input: String::new(),
                        hex: false,
                    },
                );
            }
            "远程线程注入" => {
                self.pending_inject_pid = Some(pid);
                let title = t!("remote_thread_injection").to_string();
                ui.show_file_dialog(
                    "proc-inject-dll",
                    FileDialog::open_file().title(title).filter("DLL", &["dll"]),
                );
            }
            "暴力搜索进程ID" => {
                self.proc_brute_pid = !self.proc_brute_pid;
                self.proc_selection_ids.clear();
                self.proc_selected = None;
                self.proc_selected_id = None;
                self.proc_selected_info = None;
                if let Some(service) = &self.proc_service {
                    service.set_brute_pid(self.proc_brute_pid);
                }
                self.save_config();
                self.toast = Some(ToastMessage::info(
                    t!(if self.proc_brute_pid {
                        "brute_force_pid_enabled"
                    } else {
                        "brute_force_pid_disabled"
                    })
                    .to_string(),
                ));
            }
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let visible = crate::ui::controls::table::visible_column_sources(
                    self,
                    "process",
                    proc_domain::PROC_COLUMN_COUNT,
                );
                let headers: Vec<String> = self
                    .data
                    .tables
                    .get("process")
                    .map(|def| {
                        visible
                            .iter()
                            .filter_map(|&source| def.cols.get(source))
                            .map(|col| tr(&col.t).into_owned())
                            .collect()
                    })
                    .unwrap_or_default();
                let rows: Vec<Vec<String>> = all_rows
                    .iter()
                    .map(|row| {
                        visible
                            .iter()
                            .filter_map(|&source| row.cells.get(source).cloned())
                            .collect()
                    })
                    .collect();
                self.pending_proc_export = Some((format.to_owned(), headers, rows));
                let title = t!("export_data").to_string();
                let filter_name = match format {
                    "json" => "JSON",
                    "txt" => "TXT",
                    _ => "HTML",
                };
                ui.show_file_dialog(
                    "proc-export",
                    FileDialog::save_file()
                        .title(title)
                        .filter(filter_name, &[format])
                        .file_name(format!("processes.{format}")),
                );
            }
            "保护进程" => {
                let target = format!("PID {pid}");
                self.kernel_mode_action(
                    crate::windows::kernel::driver_control::KernelAction::ProtectProcess,
                    &target,
                );
            }
            "禁用网络访问（WFP）" => {
                let check = if row_path.trim().is_empty() {
                    Err(crate::application::error::ValidationError::message(
                        "缺少进程可执行文件路径",
                    ))
                } else if !std::path::Path::new(row_path.trim()).is_file() {
                    Err(crate::application::error::ValidationError::message(
                        "进程可执行文件不存在",
                    ))
                } else {
                    Ok(())
                };
                if !self.ui_guard(label, check) {
                    return;
                }
                let request = crate::application::network::WfpNetworkAccessRequest::new(
                    row_path.trim(),
                    crate::application::network::WfpNetworkAccessAction::Block,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process",
                    entry: "context_menu",
                });
                if let Some(count) = self.execute_user(Ok(request)).completed() {
                    log::info!("WFP network block applied ({count} filters)");
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name}",
                        t!("disable_network_wfp")
                    )));
                }
            }
            "恢复网络访问（WFP）" => {
                let check = if row_path.trim().is_empty() {
                    Err(crate::application::error::ValidationError::message(
                        "缺少进程可执行文件路径",
                    ))
                } else {
                    Ok(())
                };
                if !self.ui_guard(label, check) {
                    return;
                }
                let request = crate::application::network::WfpNetworkAccessRequest::new(
                    row_path.trim(),
                    crate::application::network::WfpNetworkAccessAction::Restore,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process",
                    entry: "context_menu",
                });
                if let Some(count) = self.execute_user(Ok(request)).completed() {
                    log::info!("WFP network block removed ({count} filters)");
                    self.toast = Some(ToastMessage::info(format!(
                        "{}: {name}",
                        t!("restore_network_wfp")
                    )));
                }
            }
            "禁用网络访问（防火墙）" | "恢复网络访问（防火墙）" => {
                let _ = label;
                let restore = label.starts_with("恢复");
                let check = if row_path.trim().is_empty() {
                    Err(crate::application::error::ValidationError::message(
                        "缺少进程可执行文件路径",
                    ))
                } else if !restore && !std::path::Path::new(row_path.trim()).is_file() {
                    Err(crate::application::error::ValidationError::message(
                        "进程可执行文件不存在",
                    ))
                } else {
                    Ok(())
                };
                if !self.ui_guard(label, check) {
                    return;
                }
                let request = crate::application::network::FirewallProgramBlockRequest::new(
                    row_path.trim(),
                    restore,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process",
                    entry: if restore {
                        "restore_firewall"
                    } else {
                        "block_firewall"
                    },
                });
                if let Some(count) = self.execute_user(Ok(request)).completed() {
                    if restore {
                        log::info!("Removed firewall block rules for process ({count})");
                        self.toast = Some(ToastMessage::info(format!(
                            "{}: {name} ({count})",
                            t!("restore_network_firewall")
                        )));
                    } else if count >= 2 {
                        log::info!("Added firewall block rules for process");
                        self.toast = Some(ToastMessage::info(format!(
                            "{}: {name}",
                            t!("disable_network_firewall")
                        )));
                    }
                }
            }
            "定位到文件管理" => {
                let check = if row_path.trim().is_empty() {
                    Err(crate::application::error::ValidationError::message(
                        "缺少进程路径",
                    ))
                } else {
                    Ok(())
                };
                if self.ui_guard(label, check) {
                    self.locate_in_file_manager(&row_path);
                }
            }
            "创建MiniDump" | "创建FullDump" => {
                let full = label.starts_with("创建FullDump");
                self.pending_proc_dump = Some((pid, full));
                let title = if full {
                    t!("create_fulldump").to_string()
                } else {
                    t!("create_minidump").to_string()
                };
                let file_name = format!(
                    "{}_{pid}.dmp",
                    sanitize_file_stem(name.trim_end_matches(".exe"))
                );
                ui.show_file_dialog(
                    "proc-dump",
                    FileDialog::save_file()
                        .title(title)
                        .filter("DMP", &["dmp"])
                        .file_name(file_name),
                );
            }
            "扫描文件" => {
                let check = if row_path.trim().is_empty() {
                    Err(crate::application::error::ValidationError::message(
                        "缺少进程路径",
                    ))
                } else {
                    Ok(())
                };
                if self.ui_guard(label, check) {
                    self.navigate_to_page(3);
                    self.open_scan_path(PathBuf::from(row_path));
                }
            }
            other => {
                log::warn!("Unsupported process context action: {other}");
                self.toast = Some(ToastMessage::warn(format!(
                    "{}: {}",
                    tr(other),
                    t!("this_feature_is_not_implemented_yet")
                )));
            }
        }
    }

    fn inspector_pane(&mut self, ui: &mut Ui<'_>) {
        let border = ui.theme().border;
        let surface = ui.theme().surface;
        let previous_panel = self
            .filter_panel_context
            .replace("process-inspector".to_owned());
        let (_, pane_response) = ui
            .column()
            .w_fill()
            .h_fill()
            .gap(0)
            .border(1.0, border)
            .bg(surface)
            .children_with_response(|ui| {
                let Some((pid, _name)) = self.proc_selected_info.clone() else {
                    ui.column()
                        .w_fill()
                        .h_fill()
                        .items_center()
                        .justify_center()
                        .children(|ui| {
                            ui.text(t!("select_a_process")).muted();
                        });
                    return;
                };
                let inspector_tabs: Vec<(usize, String)> =
                    crate::ui::windows::process_properties::PROPERTY_TABS
                        .iter()
                        .map(|(index, label)| (*index, tr(label).into_owned()))
                        .collect();
                crate::ui::classic_tabs(ui, &mut self.inspector_tab, &inspector_tabs);
                ui.separator();
                let tab = self.inspector_tab;
                self.render_inspector_details(ui, pid, tab);
            });
        self.filter_panel_context = previous_panel;
        self.mark_filter_panel_present("process-inspector");
        if pane_response.pressed() {
            self.note_filter_panel_interaction("process-inspector");
        }
    }

    pub fn process_page(&mut self, ui: &mut Ui<'_>) {
        self.ensure_process_signatures_auto();
        let cols = self
            .data
            .tables
            .get("process")
            .map(|d| d.cols.clone())
            .unwrap_or_default();
        let sort = self.proc_sort;
        let key = proc_domain::ProcessViewKey {
            processes_revision: self.processes_revision,
            expanded_revision: self.proc_expanded_revision,
            query: self.proc_filter.clone(),
            filter_type: self.proc_filter_type,
            regex: self.proc_regex,
            tree: self.proc_tree,
            hide_system: self.proc_hide_system,
            sort: sort.map(|s| (s.column, sort_dir(s))),
            exited: self.proc_exited,
        };
        let processes = &self.processes;
        let expanded = &self.proc_expanded;
        let icons = &mut self.icons;
        let mut view = self.proc_view_cache.take_or_build(key, |key| {
            build_process_view(processes, expanded, icons, key)
        });
        let now = Instant::now();
        for (row, base) in view.rows.iter_mut().zip(view.base_highlights.iter()) {
            row.highlight = self.proc_lifecycle.highlight(&row.id, now).unwrap_or(*base);
        }
        let rows = &view.rows;
        let selected = self
            .proc_selected_id
            .as_ref()
            .and_then(|id| rows.iter().position(|row| &row.id == id));
        if selected.is_none() && self.proc_selected_id.is_some() {
            self.proc_selected_id = None;
            self.proc_selected = None;
            self.proc_selected_info = None;
        }
        let count = rows.len();

        let surface = ui.theme().surface;
        ui.column()
            .w_fill()
            .h_fill()
            .gap(0)
            .bg(surface)
            .children(|ui| {
                crate::ui::theme::paint_page_background(ui, &mut self.icons);
                let mut ih = self.inspector_height;
                if self.inspector_open {
                    ui.resizable(&mut ih)
                        .vertical()
                        .size_second()
                        .min(140.0)
                        .min_rest(160.0)
                        .first(|ui| {
                            let previous_panel =
                                self.filter_panel_context.replace("process-list".to_owned());
                            let (_, pane_response) = ui
                                .column()
                                .w_fill()
                                .h_fill()
                                .gap(0)
                                .children_with_response(|ui| {
                                    self.process_list_pane(ui, &cols, rows, count, selected, sort);
                                });
                            self.filter_panel_context = previous_panel;
                            self.mark_filter_panel_present("process-list");
                            if pane_response.pressed() {
                                self.note_filter_panel_interaction("process-list");
                            }
                        })
                        .second(|ui| {
                            self.inspector_pane(ui);
                        });
                } else {
                    let previous_panel =
                        self.filter_panel_context.replace("process-list".to_owned());
                    let (_, pane_response) = ui
                        .column()
                        .w_fill()
                        .h_fill()
                        .gap(0)
                        .children_with_response(|ui| {
                            self.process_list_pane(ui, &cols, rows, count, selected, sort);
                        });
                    self.filter_panel_context = previous_panel;
                    self.mark_filter_panel_present("process-list");
                    if pane_response.pressed() {
                        self.note_filter_panel_interaction("process-list");
                    }
                }
                self.inspector_height = ih;
            });
        self.proc_view_cache.restore(view);
    }

    fn process_list_pane(
        &mut self,
        ui: &mut Ui<'_>,
        cols: &[Col],
        rows: &[ProcRow],
        count: usize,
        mut selected: Option<usize>,
        sort: Option<Sort>,
    ) {
        {
            {
                let column_state =
                    crate::ui::controls::table::TableColumnState::take(self, "process", cols.len());
                let mut widths = column_state.initial_widths();
                let visible_sources = column_state.visible.clone();
                let columns: Vec<TableColumn> = visible_sources
                    .iter()
                    .map(|&source| {
                        let c = &cols[source];
                        TableColumn::new(&c.t)
                            .w(c.w.max(30.0))
                            .sortable()
                            .resizable()
                    })
                    .collect();
                let mut toggles: Vec<String> = Vec::new();
                let mut sort_state = column_state.sort_to_display(sort);
                let sort_cleared = sort.is_some() && sort_state.is_none();
                if sort_cleared {
                    self.proc_sort = None;
                }
                let pending_filter_return = self.pending_filter_selection_return("process");
                if let Some(action) = pending_filter_return {
                    self.proc_selection_ids.clear();
                    match action {
                        crate::app::FilterSelectionReturn::Clear => {
                            self.filter_selection_before.remove("process");
                            selected = None;
                        }
                        crate::app::FilterSelectionReturn::Restore => {
                            let key = self.take_pre_filter_selection("process");
                            selected =
                                key.and_then(|key| rows.iter().position(|row| row.id == key));
                        }
                    }
                }
                let dark = ui.theme().is_dark();
                let palette =
                    crate::ui::theme::system_palette::resolve_system_palette(&self.settings, dark);
                let exited_color = palette[0];
                let new_color = palette[1];
                let current_color = palette[3];
                let non_ms_color = palette[4];
                let suspended_color = palette[6];
                let table_colors = crate::ui::theme::table_colors();
                let hover_overlay = crate::ui::theme::table_hover_overlay(ui.theme());
                let table_surface = ui.theme().surface;
                let row_h = proc_row_height(ui);
                let pending_return_active = pending_filter_return.is_some();
                let anchor_scroll = if self.proc_scroll_pid.is_none() && !pending_return_active {
                    self.proc_view_anchor
                        .as_ref()
                        .and_then(|(anchor_id, old_index)| {
                            rows.iter()
                                .position(|row| &row.id == anchor_id)
                                .map(|new_index| (new_index as f32 - *old_index as f32) * row_h)
                        })
                        .unwrap_or(0.0)
                } else {
                    0.0
                };
                let table_width = ui.available_width();
                let strip_width = table_content_width(
                    visible_sources
                        .iter()
                        .map(|&source| cols[source].w.max(30.0)),
                    &widths,
                )
                .max(table_width)
                    + TABLE_HORIZONTAL_PADDING * 2.0;
                let gutter = self.table_gutter_enabled("process");
                // [OpenSysView cpui extension] 进程列表接入 cpui 原生行多选并同步本应用选择状态。
                let row_index_by_id: std::collections::HashMap<&str, usize> = rows
                    .iter()
                    .enumerate()
                    .map(|(index, row)| (row.id.as_str(), index))
                    .collect();
                let mut proc_selection: BTreeSet<usize> = self
                    .proc_selection_ids
                    .iter()
                    .filter_map(|id| row_index_by_id.get(id.as_str()).copied())
                    .collect();
                if pending_filter_return.is_some() {
                    proc_selection.clear();
                    if let Some(row) = selected {
                        proc_selection.insert(row);
                    }
                }
                let proc_selection_before = proc_selection.clone();
                let selected_before = selected;
                let proc_selection_draw = proc_selection.clone();
                let rendered_widths = widths.clone();
                let pointer_pos = ui.input().pointer;
                let pointer_row = Cell::new(None::<usize>);
                let pressed_row = Cell::new(None::<usize>);
                let child_pressed = Cell::new(false);
                let (row_selected_bg, row_selected_fg) =
                    crate::ui::theme::table_selection_colors(ui.theme());
                let mut table_builder = ui
                    .table(&columns, rows.len())
                    .h_fill()
                    .row_height(PROC_ROW_HEIGHT)
                    .column_widths(&mut widths)
                    .sort(&mut sort_state)
                    .selected(&mut selected)
                    .selection(&mut proc_selection)
                    .selected_bg(cpui::Color::hex(0).alpha(0.0))
                    .selected_text_color(row_selected_fg);
                if gutter {
                    table_builder = table_builder.scrollbar_gutter();
                }
                if let Some(colors) = table_colors {
                    table_builder = table_builder
                        .header_bg(colors.header_bg)
                        .header_text_color(colors.header_fg)
                        .header_divider(colors.header_divider);
                }
                if anchor_scroll != 0.0 {
                    table_builder = table_builder.scroll_by(anchor_scroll);
                }
                let table = table_builder.show(|row, index| {
                    if let Some((px, py)) = pointer_pos {
                        let rect = row.response().rect();
                        if rect.w > 0.0
                            && rect.h > 0.0
                            && px >= rect.x
                            && px <= rect.x + rect.w
                            && py >= rect.y
                            && py <= rect.y + rect.h
                        {
                            pointer_row.set(Some(index));
                        }
                    }
                    if row.response().pressed() {
                        pressed_row.set(Some(index));
                    }
                    let item = &rows[index];
                    let col_count = columns.len();
                    let row_hovered = row.response().hovered();
                    let row_selected = proc_selection_draw.contains(&index);
                    let row_bg = match item.highlight {
                        RowHighlight::New => Some(new_color),
                        RowHighlight::Exited => Some(exited_color),
                        RowHighlight::Current => Some(current_color),
                        RowHighlight::Suspended => Some(suspended_color),
                        RowHighlight::NonMicrosoft => Some(non_ms_color),
                        RowHighlight::None => None,
                    };
                    let hover_row_bg =
                        selection_over(row_bg.unwrap_or(table_surface), hover_overlay);
                    let paint_row_bg = |ui: &mut Ui<'_>| {
                        if let Some(bg) = row_bg {
                            ui.container(
                                Style::row()
                                    .absolute()
                                    .left(-TABLE_HORIZONTAL_PADDING)
                                    .top(0.0)
                                    .w(strip_width)
                                    .h(row_h)
                                    .bg(bg),
                            );
                        }
                        if row_selected {
                            ui.container(
                                Style::row()
                                    .absolute()
                                    .left(-TABLE_HORIZONTAL_PADDING)
                                    .top(0.0)
                                    .w(strip_width)
                                    .h(row_h)
                                    .bg(row_selected_bg),
                            );
                        } else if row_hovered {
                            ui.container(
                                Style::row()
                                    .absolute()
                                    .left(-TABLE_HORIZONTAL_PADDING)
                                    .top(0.0)
                                    .w(strip_width)
                                    .h(row_h)
                                    .bg(hover_row_bg),
                            );
                        }
                    };
                    for display_col in 0..col_count {
                        let source = visible_sources[display_col];
                        let cell_width = rendered_widths
                            .get(display_col)
                            .copied()
                            .filter(|width| *width >= 0.0)
                            .unwrap_or_else(|| cols[source].w.max(30.0));
                        let text = item.cells.get(source).map(String::as_str).unwrap_or("");
                        let signature_color =
                            if !row_selected && source == proc_domain::PROC_COL_SIGNATURE {
                                item.signature_status.map(|status| {
                                    palette
                                        .get(status.color_index())
                                        .copied()
                                        .unwrap_or(palette[9])
                                })
                            } else {
                                None
                            };
                        let display = if source == proc_domain::PROC_COL_SIGNATURE {
                            tr(text).into_owned()
                        } else {
                            text.to_owned()
                        };
                        if source == proc_domain::PROC_COL_NAME {
                            row.cell(|ui| {
                                if display_col == 0 {
                                    paint_row_bg(ui);
                                }
                                let indent = clamped_tree_indent(
                                    item.depth,
                                    25.0,
                                    cell_width,
                                    16.0 + 6.0 + 16.0 + 20.0,
                                );
                                ui.container(Style::row().w(cell_width).h(row_h).overflow_hidden())
                                    .children(|ui| {
                                        ui.row()
                                            .h_fill()
                                            .w_fill()
                                            .pl(indent)
                                            .gap(3)
                                            .items_center()
                                            .children(|ui| {
                                                if item.has_children {
                                                    let arrow =
                                                        if item.expanded { "▾" } else { "▸" };
                                                    let arrow_hover = ui.theme().muted;
                                                    let arrow_response = ui
                                                        .container(
                                                            Style::row()
                                                                .w(16.0)
                                                                .h(16.0)
                                                                .items_center()
                                                                .justify_center()
                                                                .rounded(3.0),
                                                        )
                                                        .hover(|s| s.bg(arrow_hover))
                                                        .children_with_response(|ui| {
                                                            ui.text(arrow).text_sm();
                                                        })
                                                        .1;
                                                    if arrow_response.pressed() {
                                                        child_pressed.set(true);
                                                    }
                                                    if arrow_response.clicked() {
                                                        toggles.push(item.id.clone());
                                                        child_pressed.set(true);
                                                    }
                                                } else {
                                                    ui.container(Style::row().w(16.0).h(16.0));
                                                }
                                                if let Some(bitmap) = item.icon.as_ref() {
                                                    ui.image(bitmap).size(16, 16);
                                                }
                                                ui.text(&display).truncate().w_fill();
                                            });
                                    });
                            });
                        } else if display_col == 0 {
                            row.cell(|ui| {
                                paint_row_bg(ui);
                                ui.container(
                                    Style::row()
                                        .w(cell_width)
                                        .h(row_h)
                                        .items_center()
                                        .overflow_hidden(),
                                )
                                .children(|ui| {
                                    if let Some(color) = signature_color {
                                        ui.text(&display).truncate().text_color(color);
                                    } else {
                                        ui.text(&display).truncate();
                                    }
                                });
                            });
                        } else if let Some(color) = signature_color {
                            row.text(&display).truncate().text_color(color);
                        } else {
                            row.text(&display).truncate();
                        }
                    }
                });
                self.register_table_response(ui, "process", &table.response());
                self.sync_scroll_position_if(
                    ui,
                    "table:process",
                    &table.response(),
                    self.proc_scroll_pid.is_none(),
                );
                let locating = self.proc_scroll_pid.is_some();
                if let Some(pid) = self.proc_scroll_pid {
                    let target = rows.iter().position(|row| row.pid == pid);
                    let metrics = ui.scroll_metrics(&table.response());
                    match (target, metrics) {
                        (Some(index), Some(metrics)) if metrics.viewport > 0.0 => {
                            let visible = (metrics.viewport / row_h).floor().max(1.0) as usize;
                            let lead = ((visible as f32) * 0.4).floor() as usize;
                            let top = index.saturating_sub(lead);
                            ui.set_top_row(&table.response(), top, 0.0);
                            self.proc_scroll_pid = None;
                        }
                        (Some(_), _) => {
                            ui.request_repaint();
                        }
                        (None, _) => {
                            self.proc_scroll_pid = None;
                        }
                    }
                }
                let sort_changed_now = table.sort_changed();
                if sort_changed_now || pending_return_active || locating {
                    self.proc_view_anchor = None;
                } else if let Some(metrics) = ui.scroll_metrics(&table.response())
                    && metrics.viewport > 0.0
                    && !rows.is_empty()
                {
                    let offset = ui.scroll_offset(&table.response());
                    let top_index = ((offset / row_h).floor() as usize).min(rows.len() - 1);
                    let visible_rows = ((metrics.viewport / row_h).ceil() as usize + 2).max(1);
                    let in_view =
                        |index: usize| index >= top_index && index < top_index + visible_rows;
                    // Hover is only transient pointer feedback, never an anchor: keep the
                    // selected row fixed, or the top visible row while scrolled away.
                    let next = if let Some(index) = selected.filter(|index| in_view(*index)) {
                        Some((rows[index].id.clone(), index))
                    } else if offset > 0.5 {
                        Some((rows[top_index].id.clone(), top_index))
                    } else {
                        None
                    };
                    self.proc_view_anchor = next;
                } else {
                    self.proc_view_anchor = None;
                }
                self.update_table_gutter(ui, "process", &table.response());
                let pointer_in_table = ui.input().pointer.is_some_and(|(px, py)| {
                    let rect = table.response().rect();
                    px >= rect.x && px <= rect.x + rect.w && py >= rect.y && py <= rect.y + rect.h
                });
                if pointer_in_table
                    && !ui.context_menu_open()
                    && (ui.input().pressed || ui.input().secondary)
                {
                    ui.focus(&table.response());
                }
                if table.response().focused() && table.response().changed() {
                    self.filter_selection_before.remove("process");
                }
                let sort_changed = table.sort_changed();
                if sort_changed {
                    proc_selection.clear();
                }
                let pointer_row_idx = if ui.context_menu_open() || !pointer_in_table {
                    None
                } else {
                    pointer_row.get()
                };
                let pointer_blank = pointer_in_table
                    && pointer_row_idx.is_none()
                    && pointer_pos.is_some_and(|(_, py)| {
                        py > crate::ui::controls::table::table_header_bottom(
                            table.response().rect(),
                            row_h,
                        )
                    });
                if child_pressed.get() {
                    selected = selected_before;
                    proc_selection = proc_selection_before.clone();
                }
                let mut row_drag =
                    ui.local_mut(("process_row_drag",), || None::<usize>, |value| *value);
                if !ui.context_menu_open() && !child_pressed.get() {
                    if ui.input().pressed && !ui.input().command && !ui.input().shift {
                        if let Some(row) = pressed_row.get() {
                            row_drag = Some(row);
                            proc_selection.clear();
                            proc_selection.insert(row);
                            selected = Some(row);
                        } else {
                            row_drag = None;
                            if pointer_blank {
                                proc_selection.clear();
                                ui.request_repaint();
                            }
                        }
                    } else if ui.input().down {
                        if let Some(start) = row_drag
                            && let Some(row) = pointer_row_idx
                        {
                            fill_process_row_range(&mut proc_selection, start, row);
                        }
                    } else if let Some(start) = row_drag {
                        if let Some(row) = pointer_row_idx {
                            fill_process_row_range(&mut proc_selection, start, row);
                        }
                        row_drag = None;
                    }
                    if !ui.input().down && !ui.input().pressed {
                        row_drag = None;
                    }
                }
                ui.local_mut(
                    ("process_row_drag",),
                    || None::<usize>,
                    |value| *value = row_drag,
                );
                self.proc_selection_ids = proc_selection
                    .iter()
                    .filter_map(|index| rows.get(*index).map(|row| row.id.clone()))
                    .collect();
                if table.response().secondary_clicked()
                    && let Some((_, col)) = ui
                        .input()
                        .pointer
                        .and_then(|at| ui.table_cell_at(&table, at))
                {
                    ui.local_mut(
                        ("process_ctx_col",),
                        || 0usize,
                        |slot| {
                            *slot = visible_sources.get(col).copied().unwrap_or(0);
                        },
                    );
                }
                let ctx_col = ui.local_mut(("process_ctx_col",), || 0usize, |slot| *slot);
                let mapped_sort = column_state.sort_from_display(sort_state);
                let columns_changed = column_state.finish(self, &widths);
                self.proc_sort = mapped_sort;
                if columns_changed || sort_changed || sort_cleared {
                    self.save_config();
                }
                let header_hit =
                    crate::ui::controls::table::header_secondary_clicked(ui, &table, row_h);
                let effective_widths: Vec<f32> = visible_sources
                    .iter()
                    .enumerate()
                    .map(|(display, &source)| {
                        widths
                            .get(display)
                            .copied()
                            .filter(|width| *width >= 0.0)
                            .unwrap_or_else(|| cols[source].w.max(30.0))
                    })
                    .collect();
                let header_clicked = self.handle_header_context_menu(
                    ui,
                    "process",
                    cols,
                    &table,
                    &visible_sources,
                    &effective_widths,
                    false,
                    true,
                    header_hit,
                );
                if sort_changed {
                    self.proc_selected = None;
                    self.proc_selected_id = None;
                    self.proc_selected_info = None;
                } else {
                    self.proc_selected = selected;
                    self.proc_selected_id =
                        selected.and_then(|index| rows.get(index).map(|row| row.id.clone()));
                }
                self.note_selected_row_key("process", self.proc_selected_id.clone());
                if !toggles.is_empty() {
                    for id in toggles {
                        if !self.proc_expanded.remove(&id) {
                            self.proc_expanded.insert(id);
                        }
                    }
                    self.proc_expanded_revision = self.proc_expanded_revision.wrapping_add(1);
                }
                let ctx_row_index = table.hovered().or(self.proc_selected);
                let activated_index = table.activated();
                if !header_clicked
                    && table.response().focused()
                    && !ui.context_menu_open()
                    && !ui.input().shortcuts.is_empty()
                {
                    let selected = self.proc_selected.and_then(|index| rows.get(index));
                    let selected_cells = selected.map(|row| row.cells.clone());
                    let ctx = TableMenuContext {
                        menu_key: "proc",
                        cells: selected_cells.as_deref(),
                        rows_empty: rows.is_empty(),
                        empty_table: false,
                    };
                    let spec = self.table_menu_spec(&ctx);
                    if let Some(label) = menu::dispatch_menu_shortcuts(ui, &spec) {
                        self.open_proc_ctx(ui, &label, selected, ctx_col, rows);
                        ui.request_repaint();
                    }
                }
                let ctx_row = ctx_row_index.and_then(|index| rows.get(index));
                let ctx_cells = ctx_row.map(|row| row.cells.clone());
                let label = if header_clicked {
                    None
                } else {
                    menu::context_menu_spec_lazy(ui, &table.response(), || {
                        let ctx = TableMenuContext {
                            menu_key: "proc",
                            cells: ctx_cells.as_deref(),
                            rows_empty: rows.is_empty(),
                            empty_table: false,
                        };
                        self.table_menu_spec(&ctx)
                    })
                };
                if let Some(label) = label {
                    self.open_proc_ctx(ui, &label, ctx_row, ctx_col, rows);
                }
                if let Some(index) = activated_index
                    && let Some(row) = rows.get(index)
                {
                    self.proc_selected = Some(index);
                    self.proc_selected_id = Some(row.id.clone());
                    self.proc_selected_info = Some((row.pid, row.name.clone()));
                    self.open_properties(ui, row.pid, &row.name, self.last_property_tab.min(12));
                } else if let Some(idx) = self.proc_selected {
                    self.proc_selected_info = rows.get(idx).map(|row| (row.pid, row.name.clone()));
                } else {
                    self.proc_selected_info = None;
                }

                ui.separator();
                let mut submitted = false;
                self.begin_filter_input(ui, "process");
                let filter_bg = ui.theme().muted;
                ui.row()
                    .w_fill()
                    .h(37)
                    .gap(8)
                    .px(8)
                    .items_center()
                    .bg(filter_bg)
                    .children(|ui| {
                        let mut filter_types: Vec<(usize, String)> =
                            std::iter::once((0usize, tr("所有").into_owned()))
                                .chain(
                                    visible_sources.iter().map(|&source| {
                                        (source + 1, tr(&cols[source].t).into_owned())
                                    }),
                                )
                                .collect();
                        if self.proc_filter_type > 0
                            && !visible_sources.contains(&(self.proc_filter_type - 1))
                            && let Some(col) = cols.get(self.proc_filter_type - 1)
                        {
                            filter_types.push((
                                self.proc_filter_type,
                                format!("{} ({})", tr(&col.t), t!("hidden_column")),
                            ));
                        }
                        ui.select(&mut self.proc_filter_type, &filter_types).small();
                        let placeholder =
                            t!("enter_filter_text_press_enter_to_save_se_5c39372c").to_string();
                        let regex_label = t!("regex").to_string();
                        let tree_label = t!("include_process_tree").to_string();
                        let exited_label = t!("show_exited_processes").to_string();
                        let history = self.proc_history.clone();
                        let mut history_open = self.proc_history_open;
                        let field = crate::ui::controls::completion::completion_field(
                            ui,
                            "proc-filter",
                            &mut self.proc_filter,
                            &history,
                            &mut history_open,
                            &placeholder,
                            &t!("search_history").to_string(),
                            false,
                            24.0,
                            true,
                        );
                        self.proc_history_open = history_open;
                        let filter_value = self.proc_filter.clone();
                        self.register_filter_input(ui, "process", &field.response, &filter_value);
                        submitted |= field.submitted;
                        if field.accepted {
                            submitted = false;
                        }
                        ui.checkbox(&mut self.proc_regex, &regex_label);
                        ui.text(format!("{}: {count}", t!("count"))).text_sm();
                        ui.vertical_separator();
                        ui.checkbox(&mut self.proc_tree, &tree_label);
                        ui.checkbox(&mut self.proc_exited, &exited_label);
                        let refreshed =
                            if let Some(ctrl) = crate::ui::theme::titlebar_control_colors() {
                                let response = ui
                                    .container(
                                        Style::row()
                                            .w(26.0)
                                            .h(22.0)
                                            .items_center()
                                            .justify_center()
                                            .rounded(5.0)
                                            .bg(ctrl.bg)
                                            .border(1.0, ctrl.border),
                                    )
                                    .hover(move |style| {
                                        style.bg(ctrl.hover_bg).border(1.0, ctrl.border)
                                    })
                                    .active(move |style| {
                                        style.bg(ctrl.active_bg).border(1.0, ctrl.border)
                                    })
                                    .children_with_response(|ui| {
                                        crate::ui::theme::paint_button_decor(ui, 22.0);
                                        ui.icon(IconName::Refresh).size(13.0).text_color(ctrl.icon);
                                    })
                                    .1;
                                ui.tooltip(&response, t!("refresh"));
                                response.clicked()
                            } else {
                                ui.button("")
                                    .icon(IconName::Refresh)
                                    .small()
                                    .ghost()
                                    .tooltip(t!("refresh"))
                                    .clicked()
                            };
                        if refreshed {
                            self.invalidate_process_signature_auto();
                            if let Some(service) = &self.proc_service {
                                service.refresh();
                            }
                        }
                        ui.text(format!("{}:", t!("refresh_interval"))).text_sm();
                        let cycles: Vec<(usize, String)> = ["1秒", "2秒", "5秒", "暂停"]
                            .iter()
                            .enumerate()
                            .map(|(index, label)| (index, tr(label).into_owned()))
                            .collect();
                        let cycle_before = self.proc_cycle;
                        ui.select(&mut self.proc_cycle, &cycles).small().w(70);
                        if self.proc_cycle != cycle_before {
                            if let Some(service) = &self.proc_service {
                                service.set_interval(App::cycle_interval(self.proc_cycle));
                            }
                            self.save_config();
                        }
                    });
                if submitted {
                    let q = self.proc_filter.clone();
                    AppConfig::remember(&mut self.proc_history, &q);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(pid: u32, name: &str) -> proc_domain::ProcessNode {
        proc_domain::ProcessNode {
            create_time: Some(1),
            cpu: "0.0".into(),
            name: name.into(),
            is_wow64: false,
            pid: pid.to_string(),
            ppid: "1".into(),
            mem: "1 MB".into(),
            disk_r: "0 B/s".into(),
            disk_w: "0 B/s".into(),
            tcp_sent_rate: "-".into(),
            tcp_received_rate: "-".into(),
            tcp_sent_total: "-".into(),
            tcp_received_total: "-".into(),
            il: "Medium".into(),
            path: format!(r"C:\Tools\{name}.exe"),
            session: "1".into(),
            user: "User".into(),
            command_line: "demo".into(),
            description: "demo".into(),
            company: "Acme".into(),
            version: "1.0".into(),
            start_time: "10:00".into(),
            suspended: false,
            signature: None,
            icon: None,
            children: Vec::new(),
        }
    }

    #[test]
    fn process_list_drag_selects_a_row_range() {
        struct Harness {
            app: App,
        }
        impl cpui::App for Harness {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.app.process_page(ui);
            }
        }
        let mut app = App::default();
        app.proc_tree = false;
        app.proc_hide_system = false;
        app.proc_exited = false;
        app.processes = vec![
            node(101, "a"),
            node(102, "b"),
            node(103, "c"),
            node(104, "d"),
        ];
        app.processes_revision = 1;
        let Ok(mut target) = cpui::Offscreen::new(900.0, 500.0, 1.0) else {
            return;
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut harness = Harness { app };
        ctx.input.pointer = None;
        ctx.frame(&mut target, &mut harness);
        ctx.frame(&mut target, &mut harness);
        let rect = harness
            .app
            .table_responses
            .get("process")
            .expect("process table response")
            .rect();
        let row_point = |index: usize| (rect.x + 80.0, rect.y + 24.0 + 24.0 * (index as f32 + 0.5));
        ctx.input.pointer = Some(row_point(0));
        ctx.frame(&mut target, &mut harness);
        ctx.input.pressed = true;
        ctx.input.down = true;
        ctx.frame(&mut target, &mut harness);
        ctx.input.pointer = Some(row_point(2));
        ctx.frame(&mut target, &mut harness);
        ctx.input.pressed = false;
        ctx.input.down = false;
        ctx.input.released = true;
        ctx.frame(&mut target, &mut harness);
        ctx.input.released = false;
        ctx.frame(&mut target, &mut harness);
        assert_eq!(harness.app.proc_selection_ids.len(), 3);
        assert!(
            harness
                .app
                .proc_selection_ids
                .iter()
                .any(|id| id.starts_with("a:101:"))
        );
        assert!(
            harness
                .app
                .proc_selection_ids
                .iter()
                .any(|id| id.starts_with("b:102:"))
        );
        assert!(
            harness
                .app
                .proc_selection_ids
                .iter()
                .any(|id| id.starts_with("c:103:"))
        );
    }
}
