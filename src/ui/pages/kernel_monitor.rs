//! 内核 → 动态监控：ETW 监控、回调监控与系统拦截页面及规则窗口。

use crate::application::error::{AppError, BackgroundError};

use crate::app::{App, MonitorRule};
use crate::messages::tr;
use crate::ui::controls::menu;
use crate::ui::toast::ToastMessage;
use crate::ui::windows::{EtwEventDetailState, FilterRulesKind, FilterRulesState, WindowKind};
use crate::windows::kernel::driver_control::KernelTable;
use crate::windows::kernel::etw_monitor::{EtwCategory, EtwFilterRule, EtwMonitorStatus};
use cpui::t;
use cpui::{Style, Ui};

fn filter_field_labels(kind: FilterRulesKind) -> Vec<String> {
    match kind {
        FilterRulesKind::Intercept => vec![
            t!("rule_field_process").to_string(),
            t!("rule_field_path").to_string(),
            t!("ip_address").to_string(),
            t!("port_header").to_string(),
            t!("action").to_string(),
        ],
        FilterRulesKind::Etw => vec![
            t!("rule_field_process").to_string(),
            t!("rule_field_pid").to_string(),
            t!("rule_field_category").to_string(),
            t!("rule_field_event").to_string(),
            t!("rule_field_path_target").to_string(),
            t!("rule_field_detail").to_string(),
        ],
        FilterRulesKind::Callback => vec![
            t!("rule_field_process").to_string(),
            t!("rule_field_pid").to_string(),
            t!("rule_field_category").to_string(),
            t!("rule_field_event").to_string(),
            t!("rule_field_path_target").to_string(),
            t!("rule_field_detail").to_string(),
            t!("result").to_string(),
        ],
    }
}

fn filter_condition_labels() -> Vec<String> {
    vec![
        t!("condition_contains").to_string(),
        t!("condition_not_contains").to_string(),
        t!("condition_equals").to_string(),
        t!("condition_not_equals").to_string(),
        t!("condition_starts_with").to_string(),
        t!("condition_ends_with").to_string(),
        t!("condition_wildcard").to_string(),
    ]
}

fn filter_action_labels(kind: FilterRulesKind) -> Vec<String> {
    match kind {
        FilterRulesKind::Intercept => vec![
            t!("block_create_process").to_string(),
            t!("block_terminate_process").to_string(),
            t!("protect_process_termination").to_string(),
            t!("block_open_process_handle").to_string(),
            t!("protect_process_handle").to_string(),
            t!("deny_thread_terminate_handle").to_string(),
            t!("block_load_module").to_string(),
            t!("block_create_file").to_string(),
            t!("block_read_file").to_string(),
            t!("block_write_file").to_string(),
            t!("block_delete_file").to_string(),
            t!("block_rename_file").to_string(),
            t!("block_hide_file").to_string(),
            t!("block_network").to_string(),
            t!("block_network_send").to_string(),
            t!("block_network_recv").to_string(),
            t!("block_create_registry_key").to_string(),
            t!("block_write_registry_value").to_string(),
            t!("block_access_registry").to_string(),
            t!("block_delete_registry").to_string(),
        ],
        _ => vec![
            t!("rule_action_include").to_string(),
            t!("rule_action_exclude").to_string(),
        ],
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleValueKind {
    Text,
    Category,
    Event,
}

pub(crate) fn monitor_index_for_table_key(key: &str) -> Option<usize> {
    match key {
        "monEtw" => Some(0),
        "monCallback" => Some(1),
        "monIntercept" => Some(2),
        _ => None,
    }
}

pub(crate) fn monitor_index_for_host(host: &str) -> Option<usize> {
    match host {
        "table-monEtw" => Some(0),
        "table-monCallback" => Some(1),
        "table-monIntercept" => Some(2),
        _ => None,
    }
}

fn monitor_table_for_index(index: usize) -> KernelTable {
    match index {
        0 => KernelTable::MonitorEtw,
        1 => KernelTable::MonitorCallback,
        _ => KernelTable::MonitorIntercept,
    }
}

const MAX_MONITOR_IMPORT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MONITOR_IMPORT_ROWS: usize = 200_000;

fn parse_monitor_log(
    content: &str,
    headers: &[String],
    col_count: usize,
    cancel: &crate::services::background::CancelToken,
) -> Result<Vec<Vec<String>>, AppError> {
    let content = content.trim_start_matches('\u{feff}').trim();
    if content.is_empty() {
        return Ok(Vec::new());
    }
    if content.starts_with('[') || content.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(content)
            .map_err(|error| AppError::backend_other(format!("JSON 解析失败：{error}")))?;
        let items = value
            .as_array()
            .or_else(|| value.get("rows").and_then(serde_json::Value::as_array))
            .ok_or_else(|| AppError::backend_other("JSON 需要是数组或包含 rows 数组"))?;
        if items.len() > MAX_MONITOR_IMPORT_ROWS {
            return Err(AppError::backend_other(format!(
                "日志行数 {} 超过上限 {MAX_MONITOR_IMPORT_ROWS} 行",
                items.len()
            )));
        }
        let mut rows = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            if index % 4096 == 0 && cancel.is_cancelled() {
                return Err(AppError::Background(BackgroundError::Cancelled));
            }
            let row = match item {
                serde_json::Value::Array(cells) => {
                    cells.iter().map(json_cell_text).collect::<Vec<_>>()
                }
                serde_json::Value::Object(map) => headers
                    .iter()
                    .map(|header| {
                        map.get(header.as_str())
                            .map(json_cell_text)
                            .unwrap_or_default()
                    })
                    .collect(),
                _ => continue,
            };
            if row.iter().any(|cell| !cell.trim().is_empty()) {
                rows.push(fit_monitor_row(row, col_count));
            }
        }
        return Ok(rows);
    }
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(b'\t')
        .has_headers(false)
        .flexible(true)
        .from_reader(content.as_bytes());
    let mut rows = Vec::new();
    let mut first_line = true;
    for (record_index, record) in reader.records().enumerate() {
        if record_index % 4096 == 0 && cancel.is_cancelled() {
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        let record = record.map_err(|error| {
            AppError::backend_other(format!("TSV 第 {} 行解析失败：{error}", record_index + 1))
        })?;
        let mut cells: Vec<String> = record.iter().map(str::to_owned).collect();
        if cells.len() == 1 && cells[0].trim().is_empty() {
            continue;
        }
        if first_line {
            first_line = false;
            if let Some(first) = cells.first_mut() {
                if let Some(stripped) = first.strip_prefix('\u{feff}') {
                    *first = stripped.to_owned();
                }
            }
            let is_header = cells.len() == headers.len()
                && cells
                    .iter()
                    .zip(headers.iter())
                    .all(|(cell, header)| cell.trim().eq_ignore_ascii_case(header));
            if is_header {
                continue;
            }
        }
        if cells.iter().all(|cell| cell.trim().is_empty()) {
            continue;
        }
        if rows.len() >= MAX_MONITOR_IMPORT_ROWS {
            return Err(AppError::backend_other(format!(
                "日志行数超过上限 {MAX_MONITOR_IMPORT_ROWS} 行"
            )));
        }
        rows.push(fit_monitor_row(cells, col_count));
    }
    Ok(rows)
}

fn load_monitor_log_file(
    path: &std::path::Path,
    headers: &[String],
    col_count: usize,
    cancel: &crate::services::background::CancelToken,
) -> Result<Vec<Vec<String>>, AppError> {
    use std::io::Read;
    let file =
        std::fs::File::open(path).map_err(|error| AppError::io("open monitor log", error))?;
    let mut bytes = Vec::new();
    file.take(MAX_MONITOR_IMPORT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| AppError::io("read monitor log", error))?;
    if bytes.len() as u64 > MAX_MONITOR_IMPORT_BYTES {
        return Err(AppError::backend_other(format!(
            "日志文件超过上限 {} MB",
            MAX_MONITOR_IMPORT_BYTES / 1024 / 1024
        )));
    }
    let content = String::from_utf8(bytes).map_err(|error| {
        AppError::backend_other(format!(
            "日志不是有效 UTF-8（字节 {}）",
            error.utf8_error().valid_up_to()
        ))
    })?;
    parse_monitor_log(&content, headers, col_count, cancel)
}

fn json_cell_text(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn fit_monitor_row(mut row: Vec<String>, col_count: usize) -> Vec<String> {
    row.truncate(col_count);
    while row.len() < col_count {
        row.push(String::new());
    }
    row
}

fn etw_detail_table(
    event: &crate::windows::kernel::etw_monitor::EtwMonitorEvent,
) -> crate::domain::process_details::DetailTable {
    use crate::domain::process_details::DetailTable;
    let name_header = t!("name").to_string();
    let value_header = t!("value").to_string();
    let mut details = DetailTable::new(&[(&name_header, 220.0), (&value_header, 720.0)], &[]);
    let mut push = |name: String, value: String| {
        details.push(vec![name, value]);
    };
    push(t!("time").to_string(), event.full_time.clone());
    push(
        t!("rule_field_category").to_string(),
        crate::windows::kernel::etw_monitor::category_label(event.category),
    );
    push(t!("event").to_string(), event.event.clone());
    push(t!("process_name").to_string(), event.process.clone());
    push(t!("process_path").to_string(), event.process_path.clone());
    push(
        t!("process_command_line").to_string(),
        event.command_line.clone(),
    );
    push(t!("pid").to_string(), event.pid.to_string());
    push(
        t!("thread_id_label").to_string(),
        event.thread_id.to_string(),
    );
    push(t!("ppid").to_string(), event.ppid.to_string());
    push(t!("path_or_target").to_string(), event.target.clone());
    push(t!("provider").to_string(), event.provider.clone());
    push(t!("provider_guid").to_string(), event.provider_guid.clone());
    push(t!("event_id").to_string(), event.event_id.to_string());
    push(t!("opcode").to_string(), event.opcode.to_string());
    push(t!("version").to_string(), event.version.to_string());
    for (name, value) in &event.properties {
        if !value.trim().is_empty() {
            push(name.clone(), value.clone());
        }
    }
    details
}

fn etw_stack_table_for_event(
    event: &crate::windows::kernel::etw_monitor::EtwMonitorEvent,
) -> crate::domain::process_details::DetailTable {
    use crate::domain::process_details::thread_stack_table;
    let mut stack = thread_stack_table();
    for (index, address) in event.stack.iter().enumerate() {
        stack.push(vec![
            index.to_string(),
            format!("0x{address:016X}"),
            String::new(),
            String::new(),
        ]);
    }
    stack
}

pub(crate) fn etw_detail_rows(
    event: &crate::windows::kernel::etw_monitor::EtwMonitorEvent,
) -> Vec<Vec<String>> {
    etw_detail_table(event).rows
}

pub(crate) fn etw_detail_export(
    event: &crate::windows::kernel::etw_monitor::EtwMonitorEvent,
) -> (Vec<String>, Vec<Vec<String>>) {
    let table = etw_detail_table(event);
    let headers = table
        .columns
        .iter()
        .map(|(title, _)| title.clone())
        .collect();
    (headers, table.rows)
}

pub(crate) fn etw_stack_export(
    event: &crate::windows::kernel::etw_monitor::EtwMonitorEvent,
) -> (Vec<String>, Vec<Vec<String>>) {
    let table = etw_stack_table_for_event(event);
    let headers = table
        .columns
        .iter()
        .map(|(title, _)| tr(title).into_owned())
        .collect();
    (headers, table.rows)
}

fn parse_stack_address(text: &str) -> Option<u64> {
    let hex = text
        .trim()
        .strip_prefix("0x")
        .or_else(|| text.trim().strip_prefix("0X"))?;
    u64::from_str_radix(hex, 16).ok()
}

fn etw_stack_frames(stack: &crate::domain::process_details::DetailTable) -> Vec<u64> {
    stack
        .rows
        .iter()
        .filter_map(|row| row.get(1).and_then(|value| parse_stack_address(value)))
        .filter(|address| *address >= 0x10000)
        .collect()
}

fn preserve_etw_stack_symbols(
    old: &crate::domain::process_details::DetailTable,
    mut next: crate::domain::process_details::DetailTable,
) -> crate::domain::process_details::DetailTable {
    use std::collections::HashMap;
    let mut loaded: HashMap<u64, (String, String)> = HashMap::new();
    for row in &old.rows {
        let Some(address) = row.get(1).and_then(|value| parse_stack_address(value)) else {
            continue;
        };
        let alias = row.get(2).cloned().unwrap_or_default();
        let path = row.get(3).cloned().unwrap_or_default();
        if !alias.is_empty() || !path.is_empty() {
            loaded.insert(address, (alias, path));
        }
    }
    for row in &mut next.rows {
        if row.len() < 4 {
            row.resize(4, String::new());
        }
        if let Some(address) = row.get(1).and_then(|value| parse_stack_address(value))
            && let Some((alias, path)) = loaded.get(&address)
        {
            if !alias.is_empty() {
                row[2] = alias.clone();
            }
            if !path.is_empty() {
                row[3] = path.clone();
            }
        }
    }
    next
}

fn apply_etw_stack_symbols(
    stack: &mut crate::domain::process_details::DetailTable,
    pid: u32,
    symbols: &[(u64, String)],
) -> usize {
    use std::collections::HashMap;
    let modules = if pid != 0 {
        crate::windows::process::process_details::module_ranges(pid)
    } else {
        Vec::new()
    };
    let mut sorted: Vec<&(String, String, u64, u64)> = modules.iter().collect();
    sorted.sort_by_key(|(_, _, base, _)| *base);
    let symbols: HashMap<u64, &str> = symbols
        .iter()
        .map(|(address, name)| (*address, name.as_str()))
        .collect();
    let mut resolved = 0usize;
    for row in &mut stack.rows {
        if row.len() < 4 {
            row.resize(4, String::new());
        }
        let Some(address) = row.get(1).and_then(|value| parse_stack_address(value)) else {
            continue;
        };
        let end = sorted.partition_point(|(_, _, base, _)| *base <= address);
        let module = sorted[..end]
            .iter()
            .rev()
            .find(|(_, _, base, size)| address < base.saturating_add(*size));
        if let Some((name, path, base, _)) = module {
            if row[3].is_empty() {
                row[3] = path.clone();
            }
            if let Some(symbol) = symbols.get(&address) {
                row[2] = (*symbol).to_owned();
                resolved += 1;
            } else if row[2].is_empty() {
                row[2] = format!("{name}+0x{:X}", address.saturating_sub(*base));
            }
        } else if let Some(symbol) = symbols.get(&address) {
            row[2] = (*symbol).to_owned();
            resolved += 1;
        }
    }
    resolved
}

impl App {
    pub(crate) fn start_monitor(&mut self, index: usize) {
        if index == 0 {
            self.start_etw_monitor();
            return;
        }
        self.start_kernel_event_session(index);
    }

    pub(crate) fn stop_kernel_event_session(&mut self, index: usize) {
        if self
            .k_event_session
            .as_ref()
            .is_some_and(|session| session.kind == index)
        {
            self.k_event_session = None;
        }
        self.k_mon_running[index] = false;
    }

    pub(crate) fn start_kernel_event_session(&mut self, index: usize) {
        if index != 1 && index != 2 {
            return;
        }
        self.stop_kernel_event_session(index);
        let rules = if index == 2 {
            match crate::windows::kernel::kernel_monitor::compile_intercept_rules(
                &self.k_int_rules,
            ) {
                Ok(rules) => Some(rules),
                Err(error) => {
                    log::warn!("intercept rules compile failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("system_intercept")
                    ))));
                    return;
                }
            }
        } else {
            None
        };
        let flags = crate::windows::kernel::kernel_monitor::monitor_all_flags();
        match crate::windows::kernel::kernel_monitor::start(index, rules, flags) {
            Ok(session) => {
                self.k_event_session = Some(session);
                self.k_event_dropped = 0;
                self.k_event_coalesced = 0;
                self.k_mon_running[index] = true;
                self.clear_monitor_table(index);
            }
            Err(error) => {
                log::warn!("start kernel event monitor failed: {error}");
                let prefix = if index == 1 {
                    t!("callback_monitor")
                } else {
                    t!("system_intercept")
                };
                self.notify_toast(Some(ToastMessage::error(format!("{prefix}: {error}"))));
            }
        }
    }

    pub(crate) fn poll_kernel_event_session(&mut self) {
        let Some(session) = self.k_event_session.as_ref() else {
            return;
        };
        let kind = session.kind;
        let mut batches = Vec::new();
        let mut error = None;
        let mut disconnected = false;
        loop {
            match session.try_recv() {
                Ok(Ok(batch)) => batches.push(batch),
                Ok(Err(err)) => {
                    error = Some(err);
                    break;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if let Some(err) = error {
            log::warn!("kernel event monitor stopped: {err}");
            let prefix = if kind == 1 {
                t!("callback_monitor")
            } else {
                t!("system_intercept")
            };
            self.notify_toast(Some(ToastMessage::error(format!("{prefix}: {err}"))));
            self.k_event_session = None;
            self.k_mon_running[kind] = false;
        } else if disconnected {
            self.k_event_session = None;
            self.k_mon_running[kind] = false;
        }
        if batches.is_empty() {
            return;
        }
        let table_key = if kind == 1 {
            "monCallback"
        } else {
            "monIntercept"
        };
        let timestamp = crate::windows::kernel::etw_monitor::current_time_text();
        let mut new_rows = Vec::new();
        for batch in batches {
            if batch.dropped_count > self.k_event_dropped {
                self.k_event_dropped = batch.dropped_count;
                log::warn!(
                    "kernel event monitor dropped events total={}",
                    batch.dropped_count
                );
            }
            if batch.coalesced_count > self.k_event_coalesced {
                self.k_event_coalesced = batch.coalesced_count;
            }
            for event in batch.events {
                let domain = match event.domain {
                    opensysview_proto::rule_domain::FILE_CREATE
                    | opensysview_proto::rule_domain::FILE_SET_INFO
                    | opensysview_proto::rule_domain::FILE_READ => t!("file").to_string(),
                    opensysview_proto::rule_domain::PROCESS_CREATE
                    | opensysview_proto::rule_domain::IMAGE_LOAD => t!("process").to_string(),
                    opensysview_proto::rule_domain::REGISTRY => t!("registry").to_string(),
                    opensysview_proto::rule_domain::HANDLE => t!("object").to_string(),
                    opensysview_proto::rule_domain::NETWORK => t!("network").to_string(),
                    _ => "?".to_string(),
                };
                let detail = if event.detail.is_empty() {
                    format!(
                        "tid={} rule={} access=0x{:X} dropped={} coalesced={}",
                        event.tid,
                        event.rule_id,
                        event.access,
                        self.k_event_dropped,
                        self.k_event_coalesced
                    )
                } else {
                    format!(
                        "{} tid={} rule={} access=0x{:X} dropped={} coalesced={}",
                        event.detail,
                        event.tid,
                        event.rule_id,
                        event.access,
                        self.k_event_dropped,
                        self.k_event_coalesced
                    )
                };
                new_rows.push(vec![
                    timestamp.clone(),
                    domain,
                    event.pid.to_string(),
                    format!(
                        "{} / {}",
                        crate::windows::kernel::kernel_monitor::event_domain_label(event.domain),
                        crate::windows::kernel::kernel_monitor::event_decision_label(
                            event.decision
                        )
                    ),
                    event.path,
                    crate::windows::kernel::kernel_monitor::event_decision_label(event.decision)
                        .to_string(),
                    detail,
                ]);
            }
        }
        if new_rows.is_empty() {
            return;
        }
        if let Some(def) = self.data.table_mut(table_key) {
            def.rows.extend(new_rows);
            const MAX_MONITOR_ROWS: usize = 4096;
            if def.rows.len() > MAX_MONITOR_ROWS {
                let excess = def.rows.len() - MAX_MONITOR_ROWS;
                def.rows.drain(..excess);
            }
            def.row_keys.clear();
            def.row_class = None;
            def.row_icons = serde_json::Value::Null;
        }
    }

    pub(crate) fn refresh_monitor(&mut self, index: usize) {
        if index == 0 {
            if self.etw_monitor.is_some() {
                self.stop_etw_monitor();
                self.start_etw_monitor();
            } else {
                self.clear_monitor_table(0);
            }
            return;
        }
        self.load_monitor(index, false);
    }

    pub(crate) fn start_etw_monitor(&mut self) {
        if self.etw_monitor.is_some() {
            return;
        }
        let rules = self.etw_filter_rules();
        let request = crate::application::kernel::EtwStartRequest {
            categories: self.k_etw_cats,
            rules,
            elevated: self.elevated,
            origin: Some(crate::application::operation::UiOrigin {
                page: "etw_monitor",
                entry: "start",
            }),
        };
        if let Some(session) = self.execute_user(Ok(request)).completed() {
            self.etw_event_details.clear();
            if let Some(def) = self.data.table_mut("monEtw") {
                def.rows.clear();
                def.row_keys.clear();
                def.row_class = None;
                def.row_icons = serde_json::Value::Null;
                def.icon_col = Some(4);
            }
            self.etw_monitor = Some(session);
            self.k_mon_running[0] = true;
            log::info!("ETW monitor starting");
        } else {
            self.k_mon_running[0] = false;
        }
    }

    pub(crate) fn stop_etw_monitor(&mut self) {
        if let Some(session) = self.etw_monitor.take() {
            let request = crate::application::kernel::EtwStopRequest {
                session,
                origin: Some(crate::application::operation::UiOrigin {
                    page: "etw_monitor",
                    entry: "stop",
                }),
            };
            let _ = self.execute_user(Ok(request));
        }
        self.k_mon_running[0] = false;
    }

    fn etw_filter_rules(&self) -> Vec<EtwFilterRule> {
        self.k_etw_rules
            .iter()
            .map(|rule| EtwFilterRule {
                field: rule.field.clone(),
                condition: rule.condition.clone(),
                value: rule.value.clone(),
                action: rule.action.clone(),
                logic: rule.logic.clone(),
            })
            .collect()
    }

    fn sync_etw_monitor_rules(&self) {
        if let Some(session) = &self.etw_monitor {
            session.set_rules(self.etw_filter_rules());
        }
    }

    pub(crate) fn poll_etw_monitor(&mut self) {
        let Some(session) = self.etw_monitor.as_ref() else {
            return;
        };
        let mut statuses = Vec::new();
        while let Ok(status) = session.status_rx.try_recv() {
            statuses.push(status);
        }
        let mut events = Vec::new();
        const DRAIN_LIMIT: usize = 2000;
        while events.len() < DRAIN_LIMIT {
            match session.events_rx.try_recv() {
                Ok(event) => events.push(event),
                Err(_) => break,
            }
        }
        for status in statuses {
            match status {
                EtwMonitorStatus::Started(warnings) => {
                    if !warnings.is_empty() {
                        let message = warnings.join("; ");
                        log::warn!("ETW monitor partially started: {message}");
                        self.notify_toast(Some(ToastMessage::warn(format!(
                            "{}: {message}",
                            t!("etw_monitor")
                        ))));
                    }
                }
                EtwMonitorStatus::Error(error) => {
                    log::warn!("ETW monitor failed: {error}");
                    self.k_mon_running[0] = false;
                    if let Some(session) = self.etw_monitor.take() {
                        session.stop();
                    }
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {error}",
                        t!("etw_monitor")
                    ))));
                }
                EtwMonitorStatus::Stopped => {
                    if let Some(session) = self.etw_monitor.take() {
                        log::warn!("ETW monitor stopped unexpectedly");
                        session.stop();
                        self.k_mon_running[0] = false;
                    }
                }
            }
        }
        if events.is_empty() {
            return;
        }
        let mut rows = Vec::with_capacity(events.len());
        let mut row_keys = Vec::with_capacity(events.len());
        let mut icon_keys = Vec::with_capacity(events.len());
        for event in events {
            let category = match event.category {
                EtwCategory::Process => t!("process"),
                EtwCategory::File => t!("file"),
                EtwCategory::Registry => t!("registry"),
                EtwCategory::Network => t!("network"),
            };
            rows.push(vec![
                event.time.clone(),
                category.to_string(),
                event.event.clone(),
                event.pid.to_string(),
                event.process.clone(),
                event.target.clone(),
                event.details.clone(),
            ]);
            icon_keys.push(self.etw_process_icon_key(event.pid, &event.process_path));
            self.etw_event_seq = self.etw_event_seq.wrapping_add(1);
            let key = format!("etw-{}", self.etw_event_seq);
            row_keys.push(key.clone());
            self.etw_event_details.insert(key, event);
        }
        let mut evicted = Vec::new();
        if let Some(def) = self.data.table_mut("monEtw") {
            def.icon_col = Some(4);
            let start_index = def.rows.len();
            let mut icons = match std::mem::replace(&mut def.row_icons, serde_json::Value::Null) {
                serde_json::Value::Object(map) => map,
                _ => serde_json::Map::new(),
            };
            for (offset, icon) in icon_keys.into_iter().enumerate() {
                if let Some(icon) = icon {
                    icons.insert(
                        (start_index + offset).to_string(),
                        serde_json::Value::String(icon),
                    );
                }
            }
            def.rows.extend(rows);
            def.row_keys.extend(row_keys);
            const MAX_MONITOR_ROWS: usize = 10_000;
            if def.rows.len() > MAX_MONITOR_ROWS {
                let excess = def.rows.len() - MAX_MONITOR_ROWS;
                def.rows.drain(..excess);
                evicted = def.row_keys.drain(..excess).collect();
                let mut shifted = serde_json::Map::new();
                for (index, icon) in icons {
                    if let Ok(old_index) = index.parse::<usize>()
                        && old_index >= excess
                    {
                        shifted.insert((old_index - excess).to_string(), icon);
                    }
                }
                icons = shifted;
            }
            def.row_icons = if icons.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::Object(icons)
            };
        }
        for key in evicted {
            self.etw_event_details.remove(&key);
        }
    }

    fn etw_process_icon_key(&mut self, pid: u32, process_path: &str) -> Option<String> {
        let path = process_path.trim();
        let key = if path.is_empty() {
            format!("etw-pid:{pid}")
        } else {
            format!("etw-path:{}", path.replace('/', "\\").to_ascii_lowercase())
        };
        if self.icons.has_cached(&key) {
            return Some(key);
        }
        let loaded = if path.is_empty() {
            crate::ui::windows::process_properties::process_icon_for_pid(&self.processes, pid)
        } else {
            crate::windows::process::process_icons::icon_for_path(path)
        }
        .or_else(|| {
            crate::ui::windows::process_properties::process_icon_for_pid(&self.processes, pid)
        })
        .or_else(|| self.icons.get("procs/app.png"));
        self.icons.set_external(&key, loaded).then_some(key)
    }

    fn load_monitor(&mut self, index: usize, start: bool) {
        let request = crate::application::kernel::MonitorRefreshRequest {
            index,
            start,
            origin: Some(crate::application::operation::UiOrigin {
                page: "monitor",
                entry: "refresh",
            }),
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn load_monitor_job(&mut self, index: usize, start: bool) {
        use crate::services::background::{DataJobKey, DataJobValue};
        if index > 0 {
            if start {
                self.start_kernel_event_session(index);
            }
            return;
        }
        let table = monitor_table_for_index(index);
        if index == 0 {
            self.etw_event_details.clear();
        }
        if let Some(def) = self.data.table_mut(table.table_key()) {
            if start {
                def.rows.clear();
                def.row_keys.clear();
                def.row_class = None;
                def.row_icons = serde_json::Value::Null;
            }
        }
        self.submit_data_job(
            DataJobKey::MonitorTable(table, start),
            move || {
                crate::application::kernel::actions::kernel_table_rows(table)
                    .map(DataJobValue::KernelTableRows)
            },
            true,
        );
    }

    pub(crate) fn clear_monitor_table(&mut self, index: usize) {
        let table = monitor_table_for_index(index);
        if index == 0 {
            self.etw_event_details.clear();
        }
        if let Some(def) = self.data.table_mut(table.table_key()) {
            def.rows.clear();
            def.row_keys.clear();
            def.row_class = None;
            def.row_icons = serde_json::Value::Null;
        }
    }

    pub(crate) fn poll_monitor_log_import(&mut self, ui: &mut Ui<'_>) {
        use crate::services::background::OneShotPoll;
        for (dialog_key, table_key) in [
            ("mon-import-etw", "monEtw"),
            ("mon-import-callback", "monCallback"),
            ("mon-import-intercept", "monIntercept"),
        ] {
            if let Some(paths) = ui.file_dialog_result(dialog_key)
                && let Some(path) = paths.first()
            {
                self.import_monitor_log(table_key, path);
            }
        }
        let Some((table_key, mut job)) = self.monitor_import_job.take() else {
            return;
        };
        match job.poll() {
            OneShotPoll::Pending => {
                self.monitor_import_job = Some((table_key, job));
                ui.request_repaint_after(std::time::Duration::from_millis(50));
            }
            OneShotPoll::Ready(Ok(rows)) => {
                let count = rows.len();
                if table_key == "monEtw" {
                    self.etw_event_details.clear();
                }
                if let Some(def) = self.data.table_mut(&table_key) {
                    def.rows = rows;
                    def.row_keys.clear();
                    def.row_class = None;
                    def.row_icons = serde_json::Value::Null;
                }
                log::info!("Imported {count} monitor log rows");
                self.notify_toast(Some(ToastMessage::info(
                    t!("monitor_log_imported", count = count).to_string(),
                )));
            }
            OneShotPoll::Ready(Err(error)) => {
                if matches!(error, AppError::Background(BackgroundError::Cancelled)) {
                    log::debug!("Monitor log import cancelled");
                } else {
                    log::warn!("Import monitor log failed: {error}");
                    let detail = crate::application::presenter::format_message(
                        &crate::application::presenter::present_error(&error),
                    );
                    self.notify_toast(Some(ToastMessage::error(format!(
                        "{}: {detail}",
                        t!("import_log_failed")
                    ))));
                }
            }
            OneShotPoll::Failed => {
                log::warn!("Import monitor log background task failed");
                self.notify_toast(Some(ToastMessage::error(t!("import_log_failed").to_string())));
            }
        }
    }

    fn import_monitor_log(&mut self, table_key: &str, path: &std::path::Path) {
        let request = crate::application::kernel::MonitorLogImportRequest {
            table_key: table_key.to_owned(),
            path: path.to_path_buf(),
            origin: Some(crate::application::operation::UiOrigin {
                page: "monitor",
                entry: "import_log",
            }),
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn import_monitor_log_job(&mut self, table_key: &str, path: &std::path::Path) {
        use crate::services::background::OneShot;
        let Some(def) = self.data.tables.get(table_key) else {
            self.notify_toast(Some(ToastMessage::error(format!(
                "{}: {}",
                t!("import_log_failed"),
                format!("missing table {table_key}")
            ))));
            return;
        };
        let headers: Vec<String> = def
            .cols
            .iter()
            .map(|col| tr(&col.t).trim().to_owned())
            .collect();
        let col_count = headers.len().max(1);
        let path = path.to_path_buf();
        let table_key = table_key.to_owned();
        let wake = self.background_wake();
        let job = OneShot::spawn_cancellable_with_wake(
            move |cancel| load_monitor_log_file(&path, &headers, col_count, &cancel),
            wake,
        );
        self.monitor_import_job = Some((table_key, job));
        self.notify_toast(Some(ToastMessage::info(t!("loading").to_string())));
    }

    pub(crate) fn etw_monitor_pane(&mut self, ui: &mut Ui<'_>) {
        self.poll_monitor_log_import(ui);
        let dropped_events = self
            .etw_monitor
            .as_ref()
            .map(|session| session.dropped_events())
            .unwrap_or(0);
        let border = ui.theme().border;
        let mut start = false;
        let mut stop = false;
        let mut clear = false;
        let mut open_rules = false;
        ui.column().w_fill().h_fill().gap(6.0).children(|ui| {
            ui.container(Style::column().w_fill().gap(4.0).p(6.0).border(1.0, border))
                .children(|ui| {
                    ui.text(t!("monitor_events")).text_sm();
                    let running = self.k_mon_running[0];
                    ui.row().w_fill().gap(16.0).items_center().children(|ui| {
                        ui.checkbox(&mut self.k_etw_cats[0], t!("process"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_etw_cats[1], t!("file"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_etw_cats[2], t!("registry"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_etw_cats[3], t!("network"))
                            .disabled(running);
                    });
                });
            ui.row().w_fill().gap(8.0).items_center().children(|ui| {
                if ui
                    .button(t!("start_etw"))
                    .disabled(self.k_mon_running[0])
                    .clicked()
                {
                    start = true;
                }
                if ui
                    .button(t!("stop"))
                    .disabled(!self.k_mon_running[0])
                    .clicked()
                {
                    stop = true;
                }
                if ui.button(t!("clear")).clicked() {
                    clear = true;
                }
                let count = self.k_etw_rules.len();
                let rules_label = format!("{} ({count}/{count})", t!("filter_rules"));
                if ui.button(rules_label).clicked() {
                    open_rules = true;
                }
                let status = if self.k_mon_running[0] {
                    t!("etw_monitor_running")
                } else {
                    t!("etw_monitor_stopped")
                };
                ui.text(status);
                if dropped_events > 0 {
                    ui.text(t!("etw_dropped_events", count = dropped_events));
                }
                ui.spacer();
            });
            self.table_pane(ui, "table-monEtw", "monEtw", true);
        });
        if start {
            if self.elevated {
                self.start_etw_monitor();
                ui.request_repaint();
            } else {
                let _ = self.request_restart_privileges_prompt(
                    ui.window(),
                    t!("admin_required").to_string(),
                    t!("etw_monitor_requires_admin").to_string(),
                );
            }
        }
        if stop {
            self.stop_etw_monitor();
        }
        if clear {
            self.clear_monitor_table(0);
        }
        if open_rules {
            self.open_filter_rules(ui, FilterRulesKind::Etw);
        }
    }

    pub(crate) fn callback_monitor_pane(&mut self, ui: &mut Ui<'_>) {
        self.poll_monitor_log_import(ui);
        let border = ui.theme().border;
        let mut start = false;
        let mut stop = false;
        let mut clear = false;
        let mut open_rules = false;
        let mut select_all = false;
        let mut deselect_all = false;
        let mut invert = false;
        ui.column().w_fill().h_fill().gap(6.0).children(|ui| {
            ui.container(Style::column().w_fill().gap(4.0).p(6.0).border(1.0, border))
                .children(|ui| {
                    ui.text(t!("monitor_callbacks")).text_sm();
                    let running = self.k_mon_running[1];
                    ui.row().w_fill().gap(12.0).items_center().children(|ui| {
                        ui.text(t!("standard_monitoring"));
                        ui.checkbox(&mut self.k_cb_std[0], t!("process"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_std[1], t!("threads_2"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_std[2], t!("image_load"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_std[3], t!("registry"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_std[4], t!("object"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_std[5], t!("file_system"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_std[6], t!("network"))
                            .disabled(running);
                    });
                    ui.row().w_fill().gap(12.0).items_center().children(|ui| {
                        ui.text(t!("extra_monitoring"));
                        ui.checkbox(&mut self.k_cb_extra[0], "NMI")
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_extra[1], t!("container_notification"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_extra[2], t!("shutdown"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_extra[3], t!("last_shutdown"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_extra[4], t!("blue_screen"))
                            .disabled(running);
                        ui.checkbox(&mut self.k_cb_extra[5], t!("power"))
                            .disabled(running);
                        ui.spacer();
                        if ui.button(t!("select_all")).disabled(running).clicked() {
                            select_all = true;
                        }
                        if ui.button(t!("deselect_all")).disabled(running).clicked() {
                            deselect_all = true;
                        }
                        if ui
                            .button(t!("invert_selection"))
                            .disabled(running)
                            .clicked()
                        {
                            invert = true;
                        }
                    });
                });
            ui.row().w_fill().gap(8.0).items_center().children(|ui| {
                if ui.button(t!("start_callback_monitor")).clicked() {
                    start = true;
                }
                if ui
                    .button(t!("stop"))
                    .disabled(!self.k_mon_running[1])
                    .clicked()
                {
                    stop = true;
                }
                if ui.button(t!("clear")).clicked() {
                    clear = true;
                }
                let count = self.k_cb_rules.len();
                let rules_label = format!("{} ({count}/{count})", t!("filter_rules"));
                if ui.button(rules_label).clicked() {
                    open_rules = true;
                }
                let status = if self.k_mon_running[1] {
                    t!("callback_monitor_running")
                } else {
                    t!("callback_monitor_stopped")
                };
                ui.text(status);
                ui.spacer();
            });
            self.table_pane(ui, "table-monCallback", "monCallback", true);
        });
        if select_all {
            self.k_cb_std = [true; 7];
            self.k_cb_extra = [true; 7];
        }
        if deselect_all {
            self.k_cb_std = [false; 7];
            self.k_cb_extra = [false; 7];
        }
        if invert {
            for value in &mut self.k_cb_std {
                *value = !*value;
            }
            for value in &mut self.k_cb_extra {
                *value = !*value;
            }
        }
        if start {
            self.start_monitor(1);
            ui.request_repaint();
        }
        if stop {
            self.stop_kernel_event_session(1);
        }
        if clear {
            self.clear_monitor_table(1);
        }
        if open_rules {
            self.open_filter_rules(ui, FilterRulesKind::Callback);
        }
    }

    pub(crate) fn intercept_monitor_pane(&mut self, ui: &mut Ui<'_>) {
        self.poll_monitor_log_import(ui);
        let mut start = false;
        let mut stop = false;
        let mut clear = false;
        let mut open_rules = false;
        ui.column().w_fill().h_fill().gap(6.0).children(|ui| {
            ui.row().w_fill().gap(8.0).items_center().children(|ui| {
                if ui.button(t!("start_interception")).clicked() {
                    start = true;
                }
                if ui
                    .button(t!("stop"))
                    .disabled(!self.k_mon_running[2])
                    .clicked()
                {
                    stop = true;
                }
                if ui.button(t!("clear")).clicked() {
                    clear = true;
                }
                let count = self.k_int_rules.len();
                let rules_label = format!("{} ({count}/{count})", t!("intercept_rules_title"));
                if ui.button(rules_label).clicked() {
                    open_rules = true;
                }
                let status = if self.k_mon_running[2] {
                    t!("intercept_monitor_running")
                } else {
                    t!("system_interception_stopped")
                };
                ui.text(status);
                ui.spacer();
            });
            self.table_pane(ui, "table-monIntercept", "monIntercept", true);
        });
        if start {
            self.start_monitor(2);
            ui.request_repaint();
        }
        if stop {
            self.stop_kernel_event_session(2);
        }
        if clear {
            self.clear_monitor_table(2);
        }
        if open_rules {
            self.open_filter_rules(ui, FilterRulesKind::Intercept);
        }
    }

    pub(crate) fn open_etw_event_detail(
        &mut self,
        ui: &mut Ui<'_>,
        event: &crate::windows::kernel::etw_monitor::EtwMonitorEvent,
        tab: usize,
    ) {
        let details = etw_detail_table(event);
        let stack = etw_stack_table_for_event(event);
        let host = format!("etw-event-detail-{}", self.next_win_id + 1);
        self.etw_detail_events.insert(host.clone(), event.clone());
        let event_name = if event.event.trim().is_empty() {
            "-"
        } else {
            event.event.trim()
        };
        let time = if event.time.trim().is_empty() {
            "-"
        } else {
            event.time.trim()
        };
        let title = format!(
            "{} - ETW - {event_name} - PID {} - {time}",
            t!("details_3"),
            event.pid
        );
        self.open_window_kind(
            ui,
            &title,
            1080.0,
            660.0,
            WindowKind::EtwEventDetail(Box::new(EtwEventDetailState {
                event: event.clone(),
                host,
                tab: usize::from(tab != 0),
                details,
                stack,
                stack_symbols_attempted: false,
            })),
        );
    }

    pub(crate) fn etw_event_detail_window(
        &mut self,
        ui: &mut Ui<'_>,
        window_id: u64,
        s: &mut EtwEventDetailState,
    ) {
        if self.pending_etw_detail_refresh == Some(window_id) {
            self.pending_etw_detail_refresh = None;
            let details = etw_detail_table(&s.event);
            let stack = etw_stack_table_for_event(&s.event);
            s.stack = preserve_etw_stack_symbols(&s.stack, stack);
            s.details = details;
        }
        if !s.stack_symbols_attempted {
            s.stack_symbols_attempted = true;
            let pid = s.event.pid;
            let frames = etw_stack_frames(&s.stack);
            if pid != 0 && !frames.is_empty() {
                let cache_dir = self.settings.symbol_cache_dir.clone();
                let modules = crate::windows::process::process_details::module_ranges(pid);
                let groups = crate::ui::windows::process_properties::group_frames_by_module(
                    &frames, &modules,
                );
                let cache_symbols =
                    crate::ui::windows::process_properties::resolve_cached_symbol_groups(
                        pid, groups, &cache_dir,
                    );
                let symbols: Vec<(u64, String)> = cache_symbols.into_iter().collect();
                apply_etw_stack_symbols(&mut s.stack, pid, &symbols);
            }
        }
        let tabs = [
            (0usize, t!("details_3").to_string()),
            (1usize, t!("call_stack").to_string()),
        ];
        let mut jump = false;
        let mut close = false;
        ui.column().w_fill().h_fill().gap(6.0).children(|ui| {
            crate::ui::classic_tabs(ui, &mut s.tab, &tabs);
            ui.separator();
            let host = if s.tab == 0 {
                format!("{}-details", s.host)
            } else {
                format!("{}-stack", s.host)
            };
            let table = if s.tab == 0 { &s.details } else { &s.stack };
            let menu = Some(if s.tab == 0 {
                "etw_detail".to_owned()
            } else {
                "thread_stack".to_owned()
            });
            self.detail_table(ui, &host, table, menu, true);
            ui.row().w_fill().gap(8.0).items_center().children(|ui| {
                ui.spacer();
                if ui
                    .button(t!("jump_to_process").to_string())
                    .small()
                    .disabled(s.event.pid == 0)
                    .clicked()
                {
                    jump = true;
                }
                if ui.button(t!("close").to_string()).small().clicked() {
                    close = true;
                }
            });
        });
        if jump {
            let pid = s.event.pid;
            self.select_process_pid(pid);
            self.pending_close_windows.push(window_id);
            ui.close_window();
        } else if close {
            self.pending_close_windows.push(window_id);
            ui.close_window();
        }
    }

    pub(crate) fn load_etw_stack_symbols_async(&mut self, window_id: u64) {
        let request = crate::application::kernel::EtwStackSymbolsRequest {
            window_id,
            origin: None,
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn load_etw_stack_symbols_job(&mut self, window_id: u64) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let base = format!("etw-event-detail-{window_id}");
        let Some(event) = self.etw_detail_events.get(&base).cloned() else {
            return;
        };
        if event.pid == 0 || event.stack.is_empty() {
            self.notify_toast(Some(ToastMessage::warn(t!("memrw_no_symbols").to_string())));
            return;
        }
        let key = DataJobKey::EtwStackSymbols(window_id, event.pid);
        if self.data_jobs.is_pending(&key) {
            self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
            return;
        }
        let pid = event.pid;
        let frames = event.stack.clone();
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let symbol_repo = self.k_sym_repo;
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                let modules = crate::windows::process::process_details::module_ranges(pid);
                let groups = crate::ui::windows::process_properties::group_frames_by_module(
                    &frames, &modules,
                );
                Ok(DataJobValue::KernelTableSymbols(
                    crate::ui::windows::process_properties::resolve_symbol_groups(
                        pid,
                        groups,
                        &cache_dir,
                        symbol_repo,
                    ),
                ))
            },
            false,
        );
        self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
    }

    pub(crate) fn finish_etw_stack_symbols(
        &mut self,
        window_id: u64,
        result: crate::services::background::SymbolLoadResult,
    ) {
        let mut resolved = 0usize;
        if let Some(window) = self.windows.get_mut(&window_id)
            && let WindowKind::EtwEventDetail(s) = &mut window.kind
        {
            resolved = apply_etw_stack_symbols(&mut s.stack, s.event.pid, &result.symbols);
        }
        if resolved > 0 {
            log::info!("符号加载完成");
            self.notify_toast(Some(ToastMessage::info(
                t!("memrw_symbols_loaded", count = resolved).to_string(),
            )));
        } else {
            let error = result
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "未找到符号".to_owned());
            log::error!("加载符号失败：{error}");
            self.notify_toast(Some(ToastMessage::error(
                t!("memrw_symbols_failed", error = error.as_str()).to_string(),
            )));
        }
    }

    fn apply_filter_rules(&mut self, s: &mut FilterRulesState) {
        match s.kind {
            FilterRulesKind::Etw => {
                self.k_etw_rules = s.rules.clone();
                self.sync_etw_monitor_rules();
            }
            FilterRulesKind::Callback => self.k_cb_rules = s.rules.clone(),
            FilterRulesKind::Intercept => {
                self.k_int_rules = s.rules.clone();
                if self
                    .k_event_session
                    .as_ref()
                    .is_some_and(|session| session.kind == 2)
                    && let Ok(specs) = crate::windows::kernel::kernel_monitor::compile_intercept_rules(
                        &self.k_int_rules,
                    )
                {
                    crate::windows::kernel::kernel_monitor::apply_rules_async(specs);
                }
            }
        }
        s.mark_applied();
    }

    pub(crate) fn filter_rules_window(&mut self, ui: &mut Ui<'_>, s: &mut FilterRulesState) {
        if std::mem::take(&mut s.focus_requested) {
            ui.focus_window();
        }
        let field_labels = filter_field_labels(s.kind);
        let condition_labels = filter_condition_labels();
        let action_labels = filter_action_labels(s.kind);
        let field_options: Vec<(usize, String)> = field_labels
            .iter()
            .enumerate()
            .map(|(index, label)| (index, label.clone()))
            .collect();
        let condition_options: Vec<(usize, String)> = condition_labels
            .iter()
            .enumerate()
            .map(|(index, label)| (index, label.clone()))
            .collect();
        let action_options: Vec<(usize, String)> = action_labels
            .iter()
            .enumerate()
            .map(|(index, label)| (index, label.clone()))
            .collect();
        let mut selected = s.selected;
        let mut logic_action: Option<(usize, String)> = None;
        let mut reset = false;
        let mut add = false;
        let mut delete = false;
        let mut apply_clicked = false;
        let mut ok_clicked = false;
        let mut cancel_clicked = false;
        let category_field = t!("rule_field_category").to_string();
        let event_field = t!("rule_field_event").to_string();
        let selected_field = field_labels.get(s.field).cloned().unwrap_or_default();
        let value_kind = if selected_field == category_field {
            RuleValueKind::Category
        } else if selected_field == event_field {
            RuleValueKind::Event
        } else {
            RuleValueKind::Text
        };
        let value_options: Vec<(String, String)> = match value_kind {
            RuleValueKind::Category => {
                let labels: Vec<String> = match s.kind {
                    FilterRulesKind::Etw => vec![
                        t!("process").to_string(),
                        t!("file").to_string(),
                        t!("registry").to_string(),
                        t!("network").to_string(),
                    ],
                    FilterRulesKind::Callback => vec![
                        t!("process").to_string(),
                        t!("rule_category_thread").to_string(),
                        t!("rule_category_image").to_string(),
                        t!("registry").to_string(),
                        t!("object").to_string(),
                        t!("file").to_string(),
                        t!("network").to_string(),
                        t!("rule_category_nmi").to_string(),
                        t!("rule_category_container").to_string(),
                        t!("shutdown").to_string(),
                        t!("blue_screen").to_string(),
                        t!("power").to_string(),
                    ],
                    FilterRulesKind::Intercept => Vec::new(),
                };
                labels
                    .into_iter()
                    .map(|label| (label.clone(), label))
                    .collect()
            }
            RuleValueKind::Event => {
                let names = match s.kind {
                    FilterRulesKind::Etw => {
                        crate::windows::kernel::etw_monitor::etw_event_name_options()
                    }
                    FilterRulesKind::Callback => {
                        crate::windows::kernel::etw_monitor::callback_event_name_options(&[])
                    }
                    FilterRulesKind::Intercept => Vec::new(),
                };
                names.into_iter().map(|name| (name.clone(), name)).collect()
            }
            RuleValueKind::Text => Vec::new(),
        };
        if value_kind != RuleValueKind::Text
            && !s.value.is_empty()
            && !value_options.iter().any(|(value, _)| value == &s.value)
        {
            s.value.clear();
        }
        let value_placeholder = match s.kind {
            FilterRulesKind::Intercept => t!("intercept_value_placeholder").to_string(),
            _ => t!("filter_value").to_string(),
        };
        let (selected_bg, selected_fg) = crate::ui::theme::table_selection_colors(ui.theme());
        let foreground = ui.theme().foreground;
        let hover_bg = crate::ui::theme::table_hover_overlay(ui.theme());
        ui.column().w_fill().h_fill().gap(6.0).children(|ui| {
            match s.kind {
                FilterRulesKind::Intercept => {
                    ui.text(t!("intercept_rules_saved_hint"));
                    ui.text(t!("intercept_rules_match_hint"));
                }
                _ => {
                    ui.text(t!("current_filter_rules"));
                    ui.text(t!("show_events_matching"));
                }
            }
            ui.row().w_fill().gap(6.0).items_center().children(|ui| {
                ui.select(&mut s.field, &field_options).w(160.0);
                ui.select(&mut s.condition, &condition_options).w(140.0);
                match value_kind {
                    RuleValueKind::Text => {
                        ui.text_input(&mut s.value)
                            .placeholder(value_placeholder.as_str())
                            .w_fill();
                    }
                    RuleValueKind::Category | RuleValueKind::Event => {
                        ui.combobox(&mut s.value, &value_options)
                            .placeholder(value_placeholder.as_str())
                            .w_fill();
                    }
                }
                ui.text(t!("then_label"));
                ui.select(&mut s.action, &action_options).w(170.0);
            });
            ui.row().w_fill().gap(8.0).items_center().children(|ui| {
                let can_reset =
                    s.field != 0 || s.condition != 0 || s.action != 0 || !s.value.is_empty();
                if ui.button(t!("reset")).disabled(!can_reset).clicked() {
                    reset = true;
                }
                ui.spacer();
                if ui.button(t!("rule_add")).clicked() {
                    add = true;
                }
                if ui
                    .button(t!("delete"))
                    .disabled(selected.is_none())
                    .clicked()
                {
                    delete = true;
                }
            });
            let field_header = t!("field").to_string();
            let condition_header = t!("condition").to_string();
            let value_header = t!("value").to_string();
            let action_header = t!("action").to_string();
            ui.container(
                Style::column()
                    .w_fill()
                    .h_fill()
                    .border(1.0, ui.theme().border),
            )
            .children(|ui| {
                ui.row()
                    .w_fill()
                    .h(26.0)
                    .px(4.0)
                    .items_center()
                    .children(|ui| {
                        ui.text(field_header.as_str()).w(150.0);
                        ui.text(condition_header.as_str()).w(110.0);
                        ui.text(value_header.as_str()).w(260.0);
                        ui.text(action_header.as_str()).w_fill();
                    });
                ui.separator();
                ui.scroll().w_fill().h_fill().children(|ui| {
                    for (index, rule) in s.rules.iter().enumerate() {
                        let mut style = Style::row().w_fill().h(26.0).px(4.0).items_center();
                        if selected == Some(index) {
                            style = style.bg(selected_bg);
                        }
                        let color = if selected == Some(index) {
                            selected_fg
                        } else {
                            foreground
                        };
                        let (_, response) = ui
                            .container(style)
                            .hover(|style| style.bg(hover_bg))
                            .children_with_response(|ui| {
                                ui.text(rule.field.as_str())
                                    .w(150.0)
                                    .truncate()
                                    .text_color(color);
                                ui.text(rule.condition.as_str()).w(110.0).text_color(color);
                                ui.text(rule.value.as_str())
                                    .w(260.0)
                                    .truncate()
                                    .text_color(color);
                                ui.text(format!("{} · {}", rule.action, tr(&rule.logic)))
                                    .w_fill()
                                    .truncate()
                                    .text_color(color);
                            });
                        if response.clicked() || response.secondary_clicked() {
                            selected = Some(index);
                        }
                        let label =
                            menu::context_menu_spec_lazy(ui, &response, || menu::MenuSpec {
                                entries: vec![
                                    menu::MenuEntry::Item(menu::MenuItemSpec::new(
                                        "逻辑与".to_owned(),
                                        t!("logic_and").to_string(),
                                    )),
                                    menu::MenuEntry::Item(menu::MenuItemSpec::new(
                                        "逻辑或".to_owned(),
                                        t!("logic_or").to_string(),
                                    )),
                                ],
                            });
                        if let Some(label) = label {
                            logic_action = Some((index, label));
                        }
                    }
                });
            });
            if s.kind == FilterRulesKind::Intercept {
                ui.text(t!("intercept_rules_note")).text_sm().muted();
            }
            ui.row().w_fill().gap(8.0).items_center().children(|ui| {
                ui.spacer();
                if ui.button(t!("ok")).primary().clicked() {
                    ok_clicked = true;
                }
                if ui.button(t!("cancel")).outline().clicked() {
                    cancel_clicked = true;
                }
                if ui
                    .button(t!("rule_apply"))
                    .disabled(!s.is_dirty())
                    .clicked()
                {
                    apply_clicked = true;
                }
            });
        });
        s.selected = selected;
        if let Some((index, logic)) = logic_action
            && let Some(rule) = s.rules.get_mut(index)
        {
            rule.logic = logic;
        }
        if reset {
            s.field = 0;
            s.condition = 0;
            s.action = 0;
            s.value.clear();
        }
        if add {
            let value = s.value.trim().to_owned();
            if value.is_empty() {
                self.notify_toast(Some(ToastMessage::warn(t!("enter_filter_value").to_string())));
            } else {
                let rule = MonitorRule {
                    field: field_labels.get(s.field).cloned().unwrap_or_default(),
                    condition: condition_labels
                        .get(s.condition)
                        .cloned()
                        .unwrap_or_default(),
                    value,
                    action: action_labels.get(s.action).cloned().unwrap_or_default(),
                    logic: "逻辑与".to_string(),
                };
                s.rules.push(rule);
                s.selected = Some(s.rules.len() - 1);
                s.value.clear();
            }
        }
        if delete {
            if let Some(index) = s.selected {
                if index < s.rules.len() {
                    s.rules.remove(index);
                    s.selected = if s.rules.is_empty() {
                        None
                    } else {
                        Some(index.min(s.rules.len() - 1))
                    };
                }
            }
        }
        if (apply_clicked || ok_clicked) && s.is_dirty() {
            self.apply_filter_rules(s);
            self.save_config();
        }
        if ok_clicked || cancel_clicked {
            ui.close_window();
        }
    }
}

#[cfg(test)]
mod monitor_import_tests {
    use super::*;

    #[test]
    fn filter_rule_edits_are_draft_until_apply() {
        let initial = vec![MonitorRule {
            field: "进程名".to_owned(),
            condition: "包含".to_owned(),
            value: "alpha.exe".to_owned(),
            action: "阻止创建进程".to_owned(),
            logic: "逻辑与".to_owned(),
        }];
        let added = MonitorRule {
            field: "进程名".to_owned(),
            condition: "包含".to_owned(),
            value: "beta.exe".to_owned(),
            action: "阻止创建进程".to_owned(),
            logic: "逻辑与".to_owned(),
        };
        let mut app = App::default();
        app.k_etw_rules = initial.clone();
        app.k_cb_rules = initial.clone();
        app.k_int_rules = initial.clone();
        for kind in [
            FilterRulesKind::Etw,
            FilterRulesKind::Callback,
            FilterRulesKind::Intercept,
        ] {
            let rules = match kind {
                FilterRulesKind::Etw => app.k_etw_rules.clone(),
                FilterRulesKind::Callback => app.k_cb_rules.clone(),
                FilterRulesKind::Intercept => app.k_int_rules.clone(),
            };
            let mut state = FilterRulesState::new(kind, rules);
            assert!(!state.is_dirty());
            state.rules.push(added.clone());
            assert!(state.is_dirty());
            let stored_len = match kind {
                FilterRulesKind::Etw => app.k_etw_rules.len(),
                FilterRulesKind::Callback => app.k_cb_rules.len(),
                FilterRulesKind::Intercept => app.k_int_rules.len(),
            };
            assert_eq!(stored_len, 1, "draft edit must not apply immediately");
            app.apply_filter_rules(&mut state);
            assert!(!state.is_dirty());
            let applied = match kind {
                FilterRulesKind::Etw => &app.k_etw_rules,
                FilterRulesKind::Callback => &app.k_cb_rules,
                FilterRulesKind::Intercept => &app.k_int_rules,
            };
            assert_eq!(applied.len(), 2);
            assert_eq!(applied[1], added);
        }

        let mut state = FilterRulesState::new(FilterRulesKind::Intercept, app.k_int_rules.clone());
        state.rules.pop();
        assert!(state.is_dirty());
        assert_eq!(app.k_int_rules.len(), 2, "delete must stay draft until apply");
        app.apply_filter_rules(&mut state);
        assert_eq!(app.k_int_rules.len(), 1);
        assert!(!state.is_dirty());
    }

    #[test]
    fn tsv_import_supports_quoted_tabs_and_header() {
        let headers = vec!["time".to_owned(), "detail".to_owned()];
        let content = "time\tdetail\n12:00:00\t\"left\tright\"\n";
        let cancel = crate::services::background::CancelToken::new();
        let rows = parse_monitor_log(content, &headers, 2, &cancel).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], "12:00:00");
        assert_eq!(rows[0][1], "left\tright");
    }

    #[test]
    #[ignore = "压力测试：50 万条 ETW 事件追加/截断/图标索引"]
    fn stress_etw_500k_events_append_trim() {
        use std::time::Instant;
        const TOTAL: usize = 500_000;
        const BATCH: usize = 2_000;
        const MAX_ROWS: usize = 10_000;
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        let mut icons = serde_json::Map::new();
        let mut details: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        let mut seq = 0usize;
        let mut samples = Vec::with_capacity(TOTAL / BATCH);
        let started = Instant::now();
        for _ in 0..(TOTAL / BATCH) {
            let frame_started = Instant::now();
            let start_index = rows.len();
            let mut new_rows = Vec::with_capacity(BATCH);
            let mut new_keys = Vec::with_capacity(BATCH);
            for offset in 0..BATCH {
                seq += 1;
                let key = format!("etw-{seq}");
                new_rows.push(vec![
                    "16:25:47.156".to_owned(),
                    "文件".to_owned(),
                    "CreateFile".to_owned(),
                    "24464".to_owned(),
                    format!("herdr-{}.exe", seq % 256),
                    r"C:\Users\Example\pwsh.exe".to_owned(),
                    "Irp=0xFFFFB907AFB4AA58, FileObject=0xFFFFB907ACF9F850, IssuingThreadId=2996"
                        .to_owned(),
                ]);
                new_keys.push(key.clone());
                details.insert(key, seq);
                icons.insert(
                    (start_index + offset).to_string(),
                    serde_json::Value::String("procs/app.png".to_owned()),
                );
            }
            rows.extend(new_rows);
            keys.extend(new_keys);
            if rows.len() > MAX_ROWS {
                let excess = rows.len() - MAX_ROWS;
                rows.drain(..excess);
                let evicted: Vec<String> = keys.drain(..excess).collect();
                let mut shifted = serde_json::Map::new();
                for (index, icon) in icons {
                    if let Ok(old_index) = index.parse::<usize>()
                        && old_index >= excess
                    {
                        shifted.insert((old_index - excess).to_string(), icon);
                    }
                }
                icons = shifted;
                for key in evicted {
                    details.remove(&key);
                }
            }
            samples.push(frame_started.elapsed());
        }
        let total_elapsed = started.elapsed();
        assert_eq!(rows.len(), MAX_ROWS);
        assert_eq!(details.len(), MAX_ROWS);
        assert_eq!(icons.len(), MAX_ROWS);
        samples.sort();
        let avg = samples.iter().map(|d| d.as_secs_f64()).sum::<f64>() / samples.len() as f64;
        let p95 = samples[(samples.len() * 95 / 100).min(samples.len() - 1)];
        let max = *samples.last().unwrap();
        println!(
            "ETW 500k append/trim: total={:.1}ms throughput={:.0} ev/s batch_avg={:.2}ms p95={:.2}ms max={:.2}ms",
            total_elapsed.as_secs_f64() * 1000.0,
            TOTAL as f64 / total_elapsed.as_secs_f64(),
            avg * 1000.0,
            p95.as_secs_f64() * 1000.0,
            max.as_secs_f64() * 1000.0,
        );
    }

    #[test]
    #[ignore = "压力测试：不同行数下 ETW 列表渲染帧耗时"]
    fn stress_etw_table_render_rows() {
        use std::time::Instant;
        struct Harness {
            app: App,
        }
        impl cpui::App for Harness {
            fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
                self.app.table_pane(ui, "table-monEtw", "monEtw", true);
            }
        }
        const FRAMES: usize = 30;
        for (mode, live_filter) in [("static", false), ("filter+update", true)] {
            for row_count in [1_000usize, 5_000, 10_000, 20_000, 50_000] {
                let mut app = App::default();
                let mut rows = Vec::with_capacity(row_count);
                let mut keys = Vec::with_capacity(row_count);
                let mut icons = serde_json::Map::with_capacity(row_count);
                for index in 0..row_count {
                    rows.push(vec![
                    "16:25:47.156".to_owned(),
                    "文件".to_owned(),
                    "CreateFile".to_owned(),
                    (1000 + index % 60000).to_string(),
                    format!("proc-{}.exe", index % 512),
                    r"C:\Users\Example\pwsh.exe".to_owned(),
                    "Irp=0xFFFFB907AFB4AA58, FileObject=0xFFFFB907ACF9F850, IssuingThreadId=2996".to_owned(),
                ]);
                    keys.push(format!("etw-{}", index + 1));
                    icons.insert(
                        index.to_string(),
                        serde_json::Value::String("procs/app.png".to_owned()),
                    );
                }
                if let Some(def) = app.data.table_mut("monEtw") {
                    def.rows = rows;
                    def.row_keys = keys;
                    def.row_icons = serde_json::Value::Object(icons);
                    def.icon_col = Some(4);
                }
                if live_filter {
                    app.table_filter
                        .insert("table-monEtw".into(), "CreateFile".into());
                    app.table_selected_key
                        .insert("table-monEtw".into(), format!("etw-{row_count}"));
                }
                let Ok(mut target) = cpui::Offscreen::new(1400.0, 800.0, 1.0) else {
                    return;
                };
                let mut ctx = cpui::Context::new(cpui::Theme::light());
                let mut harness = Harness { app };
                for _ in 0..3 {
                    ctx.frame(&mut target, &mut harness);
                }
                let mut samples = Vec::with_capacity(FRAMES);
                for _ in 0..FRAMES {
                    if live_filter {
                        let before = harness
                            .app
                            .data
                            .tables
                            .get("monEtw")
                            .map_or(0, |def| def.version);
                        let _ = harness.app.data.table_mut("monEtw");
                        let after = harness
                            .app
                            .data
                            .tables
                            .get("monEtw")
                            .map_or(0, |def| def.version);
                        assert!(
                            after > before,
                            "table_mut must bump monEtw version every live-filter frame"
                        );
                    }
                    let started = Instant::now();
                    ctx.frame(&mut target, &mut harness);
                    samples.push(started.elapsed());
                }
                samples.sort();
                let avg =
                    samples.iter().map(|d| d.as_secs_f64()).sum::<f64>() / samples.len() as f64;
                let p50 = samples[(samples.len() / 2).min(samples.len() - 1)];
                let p95 = samples[(samples.len() * 95 / 100).min(samples.len() - 1)];
                let p99 = samples[(samples.len() * 99 / 100).min(samples.len() - 1)];
                let max = *samples.last().unwrap();
                println!(
                    "ETW render mode={mode} rows={row_count} frames={FRAMES} app=opensysview/{} rust={} profile={}: avg={:.2}ms p50={:.2}ms p95={:.2}ms p99={:.2}ms max={:.2}ms",
                    env!("CARGO_PKG_VERSION"),
                    option_env!("RUSTC_VERSION").unwrap_or("unknown"),
                    if cfg!(debug_assertions) {
                        "debug"
                    } else {
                        "release"
                    },
                    avg * 1000.0,
                    p50.as_secs_f64() * 1000.0,
                    p95.as_secs_f64() * 1000.0,
                    p99.as_secs_f64() * 1000.0,
                    max.as_secs_f64() * 1000.0
                );
            }
        }
    }

    #[test]
    fn json_import_accepts_rows_wrapper_without_cloning_cells() {
        let headers = vec!["a".to_owned(), "b".to_owned()];
        let content = r#"{"rows":[["x","y"],{"a":"1","b":2}]}"#;
        let cancel = crate::services::background::CancelToken::new();
        let rows = parse_monitor_log(content, &headers, 2, &cancel).unwrap();
        assert_eq!(rows, vec![vec!["x", "y"], vec!["1", "2"]]);
    }
}
