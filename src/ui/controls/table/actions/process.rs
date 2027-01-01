use super::super::*;

fn monitor_cell_value(cells: &[String], index: usize) -> Option<String> {
    cells
        .get(index)
        .map(|cell| cell.trim())
        .filter(|cell| !cell.is_empty() && *cell != "-")
        .map(str::to_owned)
}

fn monitor_filter_value(cells: &[String], hovered_col: usize) -> Option<(String, usize)> {
    if let Some(value) = monitor_cell_value(cells, hovered_col) {
        return Some((value, hovered_col + 1));
    }
    cells.iter().find_map(|cell| {
        let value = cell.trim();
        (!value.is_empty() && value != "-").then(|| (value.to_owned(), 0))
    })
}

fn monitor_intercept_value(
    host: &str,
    cells: &[String],
    hovered_col: usize,
) -> Option<(String, usize)> {
    let pid_col = if host == "table-monEtw" { 3 } else { 2 };
    if hovered_col != 0
        && hovered_col != pid_col
        && let Some(value) = monitor_cell_value(cells, hovered_col)
    {
        return Some((value, hovered_col));
    }
    let order: &[usize] = if host == "table-monEtw" {
        &[5, 4, 6, 2]
    } else {
        &[4, 1, 6, 3]
    };
    order
        .iter()
        .find_map(|index| monitor_cell_value(cells, *index).map(|value| (value, *index)))
}

fn intercept_action_for_text(
    lower: &str,
    block_process: &str,
    block_file: &str,
    block_network: &str,
    block_registry: &str,
) -> String {
    if lower.contains("process") || lower.contains("进程") || lower.contains("create") {
        block_process.to_owned()
    } else if lower.contains("network")
        || lower.contains("网络")
        || lower.contains("socket")
        || lower.contains("tcp")
        || lower.contains("udp")
    {
        block_network.to_owned()
    } else if lower.contains("registry") || lower.contains("注册表") {
        block_registry.to_owned()
    } else {
        block_file.to_owned()
    }
}

fn monitor_intercept_rule(host: &str, hovered_col: usize, value: &str) -> (String, String) {
    let lower = value.to_ascii_lowercase();
    let process_col = if host == "table-monEtw" { 4 } else { 1 };
    let path_col = if host == "table-monEtw" { 5 } else { 4 };
    let action_col = if host == "table-monEtw" { 2 } else { 3 };
    let field_process = t!("rule_field_process").to_string();
    let field_path = t!("rule_field_path").to_string();
    let field_ip = t!("ip_address").to_string();
    let field_port = t!("port_header").to_string();
    let field_action = t!("action").to_string();
    let block_process = t!("block_create_process").to_string();
    let block_file = t!("block_write_file").to_string();
    let block_network = t!("block_network").to_string();
    let block_registry = t!("block_access_registry").to_string();
    let looks_path = value.contains(":\\") || value.starts_with("\\\\") || value.contains('/');
    let is_registry = lower.starts_with("hklm")
        || lower.starts_with("hkcu")
        || lower.starts_with("hkcr")
        || lower.starts_with("hkey_")
        || lower.contains("\\registry\\");
    if hovered_col == process_col && !looks_path {
        return (field_process, block_process);
    }
    if value.parse::<std::net::IpAddr>().is_ok() {
        return (field_ip, block_network);
    }
    if value.parse::<u16>().is_ok() {
        return (field_port, block_network);
    }
    if is_registry {
        return (field_path, block_registry);
    }
    if looks_path {
        return (field_path, block_file);
    }
    if hovered_col == path_col {
        return (field_path, block_file);
    }
    if hovered_col == action_col || (host == "table-monEtw" && hovered_col == 2) {
        let action = intercept_action_for_text(
            &lower,
            &block_process,
            &block_file,
            &block_network,
            &block_registry,
        );
        return (field_action, action);
    }
    if lower.ends_with(".exe") || lower.ends_with(".dll") || lower.ends_with(".sys") {
        return (field_process, block_process);
    }
    (field_path, block_file)
}

fn monitor_row_path(host: &str, cells: &[String]) -> String {
    let preferred = if host == "table-monEtw" { 5 } else { 4 };
    cells
        .get(preferred)
        .and_then(|cell| extract_file_path_from_text(cell))
        .or_else(|| {
            cells
                .iter()
                .find_map(|cell| extract_file_path_from_text(cell))
        })
        .unwrap_or_default()
}

fn monitor_table_title(host: &str) -> String {
    match host {
        "table-monEtw" => t!("etw_monitor").to_string(),
        "table-monCallback" => t!("callback_monitor").to_string(),
        _ => t!("system_intercept").to_string(),
    }
}

impl App {
    fn monitor_column(&self, host: &str, candidates: &[&str], fallback: usize) -> usize {
        self.data
            .table_key_for(host)
            .and_then(|key| self.data.tables.get(key))
            .and_then(|def| {
                def.cols.iter().position(|col| {
                    let title = col.t.trim().to_ascii_lowercase();
                    candidates.iter().any(|candidate| title == *candidate)
                })
            })
            .unwrap_or(fallback)
    }

    fn monitor_row_pid(&self, host: &str, cells: &[String]) -> u32 {
        let pid_col = self.monitor_column(
            host,
            &["pid", "进程id", "进程 id", "process id", "processid"],
            if host == "table-monEtw" { 3 } else { 2 },
        );
        cells
            .get(pid_col)
            .and_then(|value| parse_pid_cell(value))
            .unwrap_or(0)
    }

    pub(crate) fn handle_monitor_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
        cells: &[String],
        hovered_col: usize,
    ) -> bool {
        let Some(index) = crate::ui::pages::kernel_monitor::monitor_index_for_host(host) else {
            return false;
        };
        match label {
            "刷新" => {
                self.refresh_monitor(index);
                ui.request_repaint();
                true
            }
            "筛选显示" => {
                if let Some((value, filter_type)) = monitor_filter_value(cells, hovered_col) {
                    self.table_filter.insert(host.to_owned(), value);
                    self.table_filter_type.insert(host.to_owned(), filter_type);
                    ui.request_repaint();
                }
                true
            }
            "拦截此值" => {
                let Some((value, col)) = monitor_intercept_value(host, cells, hovered_col) else {
                    return true;
                };
                let (field, action) = monitor_intercept_rule(host, col, &value);
                let rule = crate::app::MonitorRule {
                    field,
                    condition: t!("condition_contains").to_string(),
                    value: value.clone(),
                    action,
                    logic: "逻辑与".to_string(),
                };
                if self.k_int_rules.iter().any(|existing| {
                    existing.field == rule.field
                        && existing.condition == rule.condition
                        && existing.value == rule.value
                        && existing.action == rule.action
                }) {
                    self.notify_toast(Some(ToastMessage::info(t!("intercept_rule_exists").to_string())));
                } else {
                    self.k_int_rules.push(rule);
                    self.save_config();
                    log::info!("Added intercept rule from monitor value");
                    self.notify_toast(Some(ToastMessage::info(
                        t!("intercept_rule_added", value = value.as_str()).to_string(),
                    )));
                    ui.request_repaint();
                }
                true
            }
            "导入日志" => {
                let suffix = match index {
                    0 => "etw",
                    1 => "callback",
                    _ => "intercept",
                };
                let title = t!("import_log").to_string();
                ui.show_file_dialog(
                    &format!("mon-import-{suffix}"),
                    FileDialog::open_file()
                        .title(title)
                        .filter("Log", &["log", "txt", "tsv", "json"]),
                );
                true
            }
            "导出日志" => {
                if let Some((headers, rows)) = self.static_table_export_data(host) {
                    let title = monitor_table_title(host);
                    let stem = host.strip_prefix("table-").unwrap_or(host);
                    self.export_table_rows(ui, "txt", headers, rows, stem, &title);
                }
                true
            }
            "查看详情" => {
                if host == "table-monEtw"
                    && let Some(event) = row_key
                        .and_then(|key| self.etw_event_details.get(key))
                        .cloned()
                {
                    self.open_etw_event_detail(ui, &event, 0);
                    return true;
                }
                let headers: Vec<String> = self
                    .data
                    .table_key_for(host)
                    .and_then(|key| self.data.tables.get(key))
                    .map(|def| def.cols.iter().map(|col| tr(&col.t).into_owned()).collect())
                    .unwrap_or_default();
                let table_key = self.data.table_key_for(host).map(str::to_owned);
                let source = match table_key.as_deref() {
                    Some("logBsod") => t!("blue_screen_log").to_string(),
                    Some("logSystem") => t!("system_log").to_string(),
                    Some("logSecurity") => t!("security_log").to_string(),
                    Some("logProgram") => t!("application_log").to_string(),
                    _ if host.starts_with("table-mon") => monitor_table_title(host),
                    _ => table_key.clone().unwrap_or_else(|| host.to_owned()),
                };
                let title = crate::ui::windows::detail_window_title(&source, &headers, cells);
                if table_key.as_deref() == Some("logBsod") {
                    let (table, detail) = crate::app::App::log_bsod_detail(&headers, cells);
                    self.open_log_detail(ui, &title, table, detail);
                } else if matches!(table_key.as_deref(), Some("logSystem" | "logSecurity")) {
                    let (table, detail) = crate::app::App::log_detail(&headers, cells);
                    self.open_log_detail(ui, &title, table, detail);
                } else if table_key.as_deref() == Some("logProgram") {
                    let (table, detail) =
                        crate::app::App::log_program_detail(&headers, cells, row_key);
                    self.open_log_detail(ui, &title, table, detail);
                } else {
                    let table = crate::app::App::row_detail_table(&headers, cells);
                    self.open_row_detail(ui, &title, table);
                }
                true
            }
            "查看调用栈" => {
                if host == "table-monEtw"
                    && let Some(event) = row_key
                        .and_then(|key| self.etw_event_details.get(key))
                        .cloned()
                {
                    self.open_etw_event_detail(ui, &event, 1);
                    return true;
                }
                let pid = self.monitor_row_pid(host, cells);
                if !self.ui_guard(
                    label,
                    if pid != 0 {
                        Ok(())
                    } else {
                        Err(crate::application::error::ValidationError::message(
                            "缺少 PID",
                        ))
                    },
                ) {
                    return true;
                }
                self.open_thread_info_tab(ui, pid, None, 3);
                true
            }
            "查看进程" => {
                let pid = self.monitor_row_pid(host, cells);
                if !self.ui_guard(
                    label,
                    if pid != 0 {
                        Ok(())
                    } else {
                        Err(crate::application::error::ValidationError::message(
                            "缺少 PID",
                        ))
                    },
                ) {
                    return true;
                }
                let name_col = self.monitor_column(
                    host,
                    &["进程", "进程名", "process", "process name"],
                    if host == "table-monEtw" { 4 } else { 1 },
                );
                let name = cells.get(name_col).cloned().unwrap_or_default();
                self.open_properties(ui, pid, &name, 0);
                true
            }
            "扫描文件" => {
                let path = monitor_row_path(host, cells);
                self.ctx_scan_file(&path);
                true
            }
            "定位到文件管理" => {
                let path = monitor_row_path(host, cells);
                if !self.ui_guard(
                    label,
                    if path.trim().is_empty() {
                        Err(crate::application::error::ValidationError::message(
                            "缺少文件路径",
                        ))
                    } else {
                        Ok(())
                    },
                ) {
                    return true;
                }
                self.locate_in_file_manager(&path);
                true
            }
            "定位到资源管理器" => {
                let path = monitor_row_path(host, cells);
                self.ctx_show_in_explorer(&path);
                true
            }
            "属性" => {
                let path = monitor_row_path(host, cells);
                self.ctx_show_file_properties(&path);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn handle_log_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        label: &str,
        row_key: Option<&str>,
        cells: &[String],
    ) -> bool {
        if !menu_key.starts_with("log_") {
            return false;
        }
        match label {
            "刷新" => {
                let index = match menu_key {
                    "log_bsod" => 0,
                    "log_system" => 1,
                    "log_security" => 2,
                    "log_program" => 3,
                    _ => return false,
                };
                self.last_refreshed_log = Some(index);
                self.refresh_log_table(index);
                ui.request_repaint();
                true
            }
            "查看详情" => {
                self.handle_table_activate(ui, host, menu_key, row_key, cells);
                true
            }
            "Open File Location" => {
                let path = cells
                    .iter()
                    .rev()
                    .map(String::as_str)
                    .find(|value| value.contains(":\\") || value.starts_with("\\\\"))
                    .map(str::to_owned)
                    .unwrap_or_else(|| {
                        crate::windows::storage::prefetch::prefetch_dir()
                            .display()
                            .to_string()
                    });
                self.ctx_show_in_explorer(&path);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn handle_static_table_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
        hovered_col: usize,
    ) -> bool {
        if !matches!(
            label,
            "复制单格" | "复制选中行" | "复制全部数据" | "导出json" | "导出txt" | "导出html"
        ) {
            return false;
        }
        let Some((headers, rows)) = self.static_table_export_data(host) else {
            return false;
        };
        match label {
            "复制单格" => {
                let cell = cells
                    .get(hovered_col)
                    .or_else(|| cells.first())
                    .cloned()
                    .unwrap_or_default();
                ui.copy_text(cell);
                self.notify_toast(Some(ToastMessage::info(t!("cell_copied").to_string())));
            }
            "复制选中行" => {
                let text = self.project_host_row_text(host, cells);
                ui.copy_text(text);
                self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
            }
            "复制全部数据" => self.copy_table_rows(ui, &rows),
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let stem = if host == "win-modsearch" {
                    "modSearch"
                } else {
                    host.strip_prefix("table-").unwrap_or(host)
                };
                let title = match host {
                    "win-modsearch" => t!("search_modules_handles").to_string(),
                    "table-memStats" => t!("memory_statistics").to_string(),
                    "table-memLayout" => t!("memory_layout").to_string(),
                    "table-addrTrans" => t!("address_translation").to_string(),
                    "table-memSearch" => t!("memory_search").to_string(),
                    "table-fsTree" | "table-fsFiles" => t!("file_manager").to_string(),
                    "table-regTree" | "table-regValues" => t!("registry_manager").to_string(),
                    "table-unlock" => t!("file_unlock").to_string(),
                    "table-filePending" => t!("pending_file_operations").to_string(),
                    "table-av" => t!("antivirus_manager").to_string(),
                    "table-kupdate" => t!("windows_update").to_string(),
                    "table-defender" | "table-defenderExcl" => t!("defender_control").to_string(),
                    "table-hvInfo" | "table-hvProc" | "table-hvHyper" | "table-hvSec" => {
                        "Hyper-V".to_string()
                    }
                    "table-ports" => t!("ports").to_string(),
                    "table-monEtw" => t!("etw_monitor").to_string(),
                    "table-monCallback" => t!("callback_monitor").to_string(),
                    "table-monIntercept" => t!("system_intercept").to_string(),
                    "table-logBsod" => t!("blue_screen_log").to_string(),
                    "table-logSystem" => t!("system_log").to_string(),
                    "table-logSecurity" => t!("security_log").to_string(),
                    "table-logProgram" => t!("application_log").to_string(),
                    _ => t!("file_scanner").to_string(),
                };
                self.export_table_rows(ui, format, headers, rows, stem, &title);
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn handle_demangle_ctx(&mut self, host: &str) -> bool {
        let Some(key) = self.data.table_key_for(host) else {
            return false;
        };
        let (target_key, name_column) = match key {
            "importTable" | "importFuncs" => ("importFuncs", 6usize),
            "exportTable" | "exportFuncs" => ("exportFuncs", 3usize),
            _ => return false,
        };
        let mut changed = 0usize;
        if target_key == "importFuncs" {
            if self.import_all_rows.is_empty()
                && let Some(def) = self.data.tables.get("importFuncs")
            {
                self.import_all_rows = def.rows.clone();
            }
            for row in &mut self.import_all_rows {
                let Some(cell) = row.get_mut(name_column) else {
                    continue;
                };
                if let Some(decoded) = demangle_symbol(cell) {
                    *cell = decoded;
                    changed += 1;
                }
            }
            self.refresh_import_funcs();
        } else if let Some(def) = self.data.table_mut(target_key) {
            for row in &mut def.rows {
                let Some(cell) = row.get_mut(name_column) else {
                    continue;
                };
                if let Some(decoded) = demangle_symbol(cell) {
                    *cell = decoded;
                    changed += 1;
                }
            }
        }
        self.notify_toast(Some(ToastMessage::info(format!("Demangle: {changed}"))));
        true
    }

    pub(crate) fn handle_symbol_repo_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        label: &str,
        cells: &[String],
    ) {
        let repo_lines: Vec<String> = self
            .k_sym_path
            .split(';')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(str::to_owned)
            .collect();
        match label {
            "刷新" => {
                let env =
                    crate::windows::system::desktop::read_environment_variable("_NT_SYMBOL_PATH")
                        .unwrap_or_default();
                let lower = env.to_ascii_lowercase();
                let cn_configured = !crate::services::defaults::load()
                    .symbols
                    .cn_mirror_server
                    .trim()
                    .is_empty();
                self.k_sym_cn_mirror = cn_configured
                    && (env.trim().is_empty() || lower.contains("blackint3.com"));
                self.k_sym_official = env.trim().is_empty() || lower.contains("msdl.microsoft.com");
                self.k_sym_repo = if self.k_sym_official && !self.k_sym_cn_mirror {
                    1
                } else {
                    0
                };
                let cache_dir = self.settings.symbol_cache_dir.clone();
                self.k_sym_path = crate::ui::pages::kernel::build_symbol_repository_path(
                    self.k_sym_cn_mirror,
                    self.k_sym_official,
                    &cache_dir,
                );
                self.save_config();
            }
            "复制单格" => {
                ui.copy_text(cells.first().cloned().unwrap_or_default());
                self.notify_toast(Some(ToastMessage::info(t!("cell_copied").to_string())));
            }
            "复制选中行" => {
                ui.copy_text(cells.join("\t"));
                self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
            }
            "复制全部数据" => {
                ui.copy_text(repo_lines.join("\n"));
                self.notify_toast(Some(ToastMessage::info(t!("copied_to_clipboard").to_string())));
            }
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let headers = vec![t!("symbol_store").to_string()];
                let rows = repo_lines.into_iter().map(|line| vec![line]).collect();
                let title = t!("symbol_store").to_string();
                self.export_table_rows(ui, format, headers, rows, "symbol_repositories", &title);
            }
            _ => {}
        }
    }

    pub(crate) fn handle_etw_detail_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
        hovered_col: usize,
    ) -> bool {
        let base = host.strip_suffix("-details").unwrap_or(host);
        let Some(event) = self.etw_detail_events.get(base).cloned() else {
            return false;
        };
        let window_id = base
            .strip_prefix("etw-event-detail-")
            .and_then(|value| value.parse::<u64>().ok());
        let path_from_cells = |cells: &[String]| -> String {
            cells
                .iter()
                .map(|value| value.trim())
                .find(|value| {
                    !value.is_empty()
                        && *value != "-"
                        && (value.contains(":\\")
                            || value.starts_with("\\\\")
                            || value.starts_with("\\??\\")
                            || value.starts_with("\\Device\\"))
                })
                .unwrap_or_default()
                .to_owned()
        };
        let address_from_cells = |cells: &[String]| -> Option<u64> {
            cells
                .get(hovered_col)
                .and_then(|value| first_hex_address_in_text(value))
                .or_else(|| {
                    cells
                        .iter()
                        .find_map(|value| first_hex_address_in_text(value))
                })
                .filter(|address| *address >= 0x10000)
        };
        match label {
            "刷新" => {
                if let Some(window_id) = window_id {
                    self.pending_etw_detail_refresh = Some(window_id);
                }
                ui.request_repaint();
            }
            "反汇编地址" => {
                let address = address_from_cells(cells);
                if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                    return true;
                }
                self.open_memrw_disasm(ui, (event.pid != 0).then_some(event.pid), address);
            }
            "加载符号" => {
                if let Some(window_id) = window_id {
                    self.load_etw_stack_symbols_async(window_id);
                }
            }
            "不显示系统模块" => {
                self.thread_hide_system_module = !self.thread_hide_system_module;
                self.save_config();
                self.notify_toast(Some(ToastMessage::info(
                    t!(if self.thread_hide_system_module {
                        "system_modules_hidden"
                    } else {
                        "system_modules_shown"
                    })
                    .to_string(),
                )));
            }
            "扫描文件" => {
                let path = path_from_cells(cells);
                self.ctx_scan_file(&path);
            }
            "定位到文件管理" => {
                let path = path_from_cells(cells);
                if !self.ui_guard(
                    label,
                    if path.is_empty() {
                        Err(crate::application::error::ValidationError::message(
                            "缺少文件路径",
                        ))
                    } else {
                        Ok(())
                    },
                ) {
                    return true;
                }
                self.locate_in_file_manager(&path);
            }
            "定位到资源管理器" => {
                let path = path_from_cells(cells);
                self.ctx_show_in_explorer(&path);
            }
            "属性" => {
                let path = path_from_cells(cells);
                self.ctx_show_file_properties(&path);
            }
            "复制单格" => {
                let cell = cells
                    .get(hovered_col)
                    .or_else(|| cells.first())
                    .cloned()
                    .unwrap_or_default();
                ui.copy_text(cell);
                self.notify_toast(Some(ToastMessage::info(t!("cell_copied").to_string())));
            }
            "复制选中行" => {
                let text = self.project_host_row_text(host, cells);
                ui.copy_text(text);
                self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
            }
            "复制全部数据" => {
                let rows = crate::ui::pages::kernel_monitor::etw_detail_rows(&event);
                self.copy_table_rows(ui, &rows);
            }
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let (headers, rows) = crate::ui::pages::kernel_monitor::etw_detail_export(&event);
                let title = t!("details_3").to_string();
                let stem = format!("etw-event-{}", window_id.unwrap_or(0));
                self.export_table_rows(ui, format, headers, rows, &stem, &title);
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn handle_etw_stack_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
        hovered_col: usize,
    ) -> bool {
        let base = host.strip_suffix("-stack").unwrap_or(host);
        let Some(event) = self.etw_detail_events.get(base).cloned() else {
            return false;
        };
        let window_id = base
            .strip_prefix("etw-event-detail-")
            .and_then(|value| value.parse::<u64>().ok());
        let path_from_cells = |cells: &[String]| -> String {
            cells
                .iter()
                .map(|value| value.trim())
                .find(|value| {
                    !value.is_empty()
                        && *value != "-"
                        && (value.contains(":\\")
                            || value.starts_with("\\\\")
                            || value.starts_with("\\??\\")
                            || value.starts_with("\\Device\\"))
                })
                .unwrap_or_default()
                .to_owned()
        };
        match label {
            "刷新" => {
                if let Some(window_id) = window_id {
                    self.pending_etw_detail_refresh = Some(window_id);
                }
                ui.request_repaint();
            }
            "反汇编地址" => {
                let address = cells
                    .get(hovered_col)
                    .and_then(|value| first_hex_address_in_text(value))
                    .or_else(|| {
                        cells
                            .iter()
                            .find_map(|value| first_hex_address_in_text(value))
                    })
                    .filter(|address| *address >= 0x10000);
                if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                    return true;
                }
                self.open_memrw_disasm(ui, (event.pid != 0).then_some(event.pid), address);
            }
            "加载符号" => {
                if let Some(window_id) = window_id {
                    self.load_etw_stack_symbols_async(window_id);
                }
            }
            "不显示系统模块" => {
                self.thread_hide_system_module = !self.thread_hide_system_module;
                self.save_config();
                self.notify_toast(Some(ToastMessage::info(
                    t!(if self.thread_hide_system_module {
                        "system_modules_hidden"
                    } else {
                        "system_modules_shown"
                    })
                    .to_string(),
                )));
            }
            "扫描文件" => {
                let path = path_from_cells(cells);
                self.ctx_scan_file(&path);
            }
            "定位到文件管理" => {
                let path = path_from_cells(cells);
                if !self.ui_guard(
                    label,
                    if path.is_empty() {
                        Err(crate::application::error::ValidationError::message(
                            "缺少文件路径",
                        ))
                    } else {
                        Ok(())
                    },
                ) {
                    return true;
                }
                self.locate_in_file_manager(&path);
            }
            "定位到资源管理器" => {
                let path = path_from_cells(cells);
                self.ctx_show_in_explorer(&path);
            }
            "属性" => {
                let path = path_from_cells(cells);
                self.ctx_show_file_properties(&path);
            }
            "复制单格" => {
                let cell = cells
                    .get(hovered_col)
                    .or_else(|| cells.first())
                    .cloned()
                    .unwrap_or_default();
                ui.copy_text(cell);
                self.notify_toast(Some(ToastMessage::info(t!("cell_copied").to_string())));
            }
            "复制选中行" => {
                let text = self.project_host_row_text(host, cells);
                ui.copy_text(text);
                self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
            }
            "复制全部数据" => {
                let (_, rows) = crate::ui::pages::kernel_monitor::etw_stack_export(&event);
                self.copy_table_rows(ui, &rows);
            }
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let (headers, rows) = crate::ui::pages::kernel_monitor::etw_stack_export(&event);
                let title = t!("call_stack").to_string();
                let stem = format!("etw-call-stack-{}", window_id.unwrap_or(0));
                self.export_table_rows(ui, format, headers, rows, &stem, &title);
            }
            _ => return false,
        }
        true
    }
}
