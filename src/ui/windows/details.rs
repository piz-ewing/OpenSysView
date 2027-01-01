use super::*;

/// Builds a detail-window title that names the source table and the row's first identifier.
pub(crate) fn detail_window_title(source: &str, headers: &[String], cells: &[String]) -> String {
    let base = t!("details_3").to_string();
    let source = source.trim();
    let identifier = cells
        .iter()
        .find(|value| !value.trim().is_empty())
        .map(|value| {
            let value = value.trim();
            if value.chars().count() > 48 {
                let mut shortened: String = value.chars().take(47).collect();
                shortened.push('…');
                shortened
            } else {
                value.to_owned()
            }
        });
    let _ = headers;
    match (source.is_empty(), identifier) {
        (false, Some(identifier)) => format!("{base} - {source} - {identifier}"),
        (false, None) => format!("{base} - {source}"),
        (true, Some(identifier)) => format!("{base} - {identifier}"),
        (true, None) => base,
    }
}

pub struct RowDetailState {
    pub host: String,
    pub table: crate::domain::process_details::DetailTable,
    pub detail: Option<String>,
    pub pending_translation: Option<
        crate::services::background::OneShot<
            Result<
                crate::windows::kernel::address_translation::TranslationReport,
                crate::application::error::KernelError,
            >,
        >,
    >,
    pub pending_vad: Option<
        crate::services::background::OneShot<
            Result<crate::domain::process_details::DetailTable, crate::application::error::KernelError>,
        >,
    >,
}

pub struct EtwEventDetailState {
    pub event: crate::windows::kernel::etw_monitor::EtwMonitorEvent,
    pub host: String,
    pub tab: usize,
    pub details: crate::domain::process_details::DetailTable,
    pub stack: crate::domain::process_details::DetailTable,
    pub stack_symbols_attempted: bool,
}

impl App {
    pub fn open_row_detail(
        &mut self,
        ui: &mut Ui<'_>,
        title: &str,
        table: crate::domain::process_details::DetailTable,
    ) {
        let host = format!("row-detail-{}", self.next_win_id + 1);
        self.open_window_kind(
            ui,
            title,
            640.0,
            420.0,
            WindowKind::RowDetail(Box::new(RowDetailState {
                host,
                table,
                detail: None,
                pending_translation: None,
                pending_vad: None,
            })),
        );
    }

    pub fn open_log_detail(
        &mut self,
        ui: &mut Ui<'_>,
        title: &str,
        table: crate::domain::process_details::DetailTable,
        detail: String,
    ) {
        let host = format!("row-detail-{}", self.next_win_id + 1);
        self.open_window_kind(
            ui,
            title,
            760.0,
            500.0,
            WindowKind::RowDetail(Box::new(RowDetailState {
                host,
                table,
                detail: Some(detail),
                pending_translation: None,
                pending_vad: None,
            })),
        );
    }

    pub(crate) fn open_address_translation_detail(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        address: u64,
    ) {
        let title = format!(
            "{} - PID {pid} @ 0x{address:X}",
            t!("view_process_page_tables")
        );
        let table = crate::windows::kernel::address_translation::TranslationReport::loading_table();
        let job = crate::services::background::OneShot::spawn(move || {
            crate::windows::kernel::address_translation::TranslationReport::query(pid, address)
        });
        let host = format!("row-detail-{}", self.next_win_id + 1);
        self.open_window_kind(
            ui,
            &title,
            860.0,
            500.0,
            WindowKind::RowDetail(Box::new(RowDetailState {
                host,
                table,
                detail: None,
                pending_translation: Some(job),
                pending_vad: None,
            })),
        );
    }

    pub(crate) fn open_vad_detail(&mut self, ui: &mut Ui<'_>, pid: u32) {
        let title = format!("{} - PID {pid}", t!("view_vad"));
        let mut table = crate::domain::process_details::DetailTable::new(
            &[
                ("Address", 150.0),
                ("Size", 100.0),
                ("Protection", 110.0),
                ("Type", 90.0),
                ("Flags", 180.0),
            ],
            &[0, 1, 2],
        );
        table.row_keys.push("0".into());
        table.push(vec![
            "Loading".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
        ]);
        let job = crate::services::background::OneShot::spawn(move || {
            crate::windows::process::process_details::query_process_vad_table(pid)
        });
        let host = format!("row-detail-{}", self.next_win_id + 1);
        self.open_window_kind(
            ui,
            &title,
            760.0,
            500.0,
            WindowKind::RowDetail(Box::new(RowDetailState {
                host,
                table,
                detail: None,
                pending_translation: None,
                pending_vad: Some(job),
            })),
        );
    }

    pub fn open_properties(&mut self, ui: &mut Ui<'_>, pid: u32, name: &str, tab: usize) {
        let title = format!("{name}:{pid} {}", t!("attributes"));
        let process_path = find_process_info(&self.processes, pid)
            .map(|(_, path)| path)
            .unwrap_or_default();
        let icon = process_properties::process_icon_for_pid(&self.processes, pid).or_else(|| {
            if pid != 0 && pid != 4 && process_path.trim().is_empty() {
                self.icons.get("procs/folder.png")
            } else {
                None
            }
        });
        let tab = tab.min(12);
        if self.last_property_tab != tab {
            self.last_property_tab = tab;
            self.save_config();
        }
        log::debug!("Open process properties");
        let sec_tab = 2;
        self.open_window_kind_with_icon(
            ui,
            &title,
            900.0,
            500.0,
            WindowKind::Properties {
                pid,
                tab,
                sec_tab,
                last_refreshed_tab: None,
            },
            icon,
        );
    }

    pub fn open_thread_info(&mut self, ui: &mut Ui<'_>, pid: u32, tid: Option<u32>) {
        self.open_thread_info_tab(ui, pid, tid, 0);
    }

    pub fn open_thread_info_tab(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        tid: Option<u32>,
        tab: usize,
    ) {
        let thread_info = t!("thread_information").to_string();
        let title = match tid {
            Some(tid) => format!("{thread_info} {pid}.{tid}"),
            None => format!("{thread_info} {pid}"),
        };
        self.open_window_kind(
            ui,
            &title,
            1030.0,
            530.0,
            WindowKind::ThreadInfo {
                pid,
                tid,
                tab,
                last_refreshed_tab: None,
            },
        );
    }

    pub(crate) fn row_detail_table(
        headers: &[String],
        cells: &[String],
    ) -> crate::domain::process_details::DetailTable {
        let name = t!("name").to_string();
        let value = t!("value").to_string();
        let mut table = crate::domain::process_details::DetailTable::new(
            &[(&name, 180.0), (&value, 460.0)],
            &[],
        );
        for (index, header) in headers.iter().enumerate() {
            table.push(vec![
                header.clone(),
                cells.get(index).cloned().unwrap_or_default(),
            ]);
        }
        table
    }

    /// 日志详情：字段/值表格 + 摘要按分号展开后的多行详细信息。
    pub(crate) fn log_detail(
        headers: &[String],
        cells: &[String],
    ) -> (crate::domain::process_details::DetailTable, String) {
        let table = Self::log_field_table(headers, cells);
        (table, Self::log_summary_lines(cells).join("\n"))
    }

    /// 蓝屏日志详情：字段/值表格 + 摘要展开后的多行详细信息（含 DMP 文件路径）。
    pub(crate) fn log_bsod_detail(
        headers: &[String],
        cells: &[String],
    ) -> (crate::domain::process_details::DetailTable, String) {
        let mut table = Self::log_field_table(headers, cells);
        let dmp = Self::log_dmp_path(cells);
        let dmp_display = if dmp.is_empty() { "-".to_owned() } else { dmp };
        let dmp_label = t!("dmp_file_path").to_string();
        table.push(vec![dmp_label.clone(), dmp_display.clone()]);
        let mut lines = Self::log_summary_lines(cells);
        lines.push(format!("{dmp_label}: {dmp_display}"));
        (table, lines.join("\n"))
    }

    pub(super) fn log_summary_lines(cells: &[String]) -> Vec<String> {
        cells
            .get(4)
            .map(String::as_str)
            .unwrap_or("")
            .split(';')
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect()
    }

    pub(super) fn log_field_table(
        headers: &[String],
        cells: &[String],
    ) -> crate::domain::process_details::DetailTable {
        let field = t!("field").to_string();
        let value = t!("value").to_string();
        let mut table = crate::domain::process_details::DetailTable::new(
            &[(&field, 160.0), (&value, 600.0)],
            &[],
        );
        table.striped = true;
        for (index, header) in headers.iter().enumerate() {
            table.push(vec![
                header.clone(),
                cells.get(index).cloned().unwrap_or_default(),
            ]);
        }
        table
    }

    /// 程序日志详情：字段/值表格 + Prefetch 运行时间等摘要信息。
    pub(crate) fn log_program_detail(
        headers: &[String],
        cells: &[String],
        _row_key: Option<&str>,
    ) -> (crate::domain::process_details::DetailTable, String) {
        let table = Self::log_field_table(headers, cells);
        let pf_name = cells.get(7).map(|value| value.trim()).unwrap_or("");
        let path_text = cells.get(8).map(|value| value.trim()).unwrap_or("");
        let path = if !path_text.is_empty() && std::path::Path::new(path_text).exists() {
            std::path::PathBuf::from(path_text)
        } else if !pf_name.is_empty() {
            crate::windows::storage::prefetch::prefetch_dir().join(pf_name)
        } else {
            std::path::PathBuf::from(path_text)
        };
        match crate::windows::storage::prefetch::read_prefetch(&path) {
            Ok(info) => {
                let format_time = |ticks: u64| {
                    if ticks == 0 {
                        "-".to_owned()
                    } else {
                        crate::windows::format_local_filetime_dash(ticks)
                    }
                };
                let recent = info.run_times.first().copied().unwrap_or(info.last_run);
                let mut lines = vec![
                    format!("{}: {}", t!("version"), info.version),
                    format!(
                        "{}: {}",
                        t!("run_count"),
                        if info.run_count == 0 {
                            "-".to_owned()
                        } else {
                            info.run_count.to_string()
                        }
                    ),
                    format!("{}: {:08X}", t!("prefetch_hash"), info.hash),
                    format!(
                        "{}: {:.1} KB",
                        t!("file_size"),
                        info.file_size as f64 / 1024.0
                    ),
                    format!("{}: {}", t!("recent_run_time"), format_time(recent)),
                ];
                for ticks in info.run_times.iter().skip(1) {
                    lines.push(format_time(*ticks));
                }
                lines.push(format!(
                    "{}: {}",
                    t!("modified_time"),
                    format_time(info.modified)
                ));
                (table, lines.join("\n"))
            }
            Err(error) => {
                log::warn!("读取 Prefetch 详情失败 {}：{error}", path.display());
                (table, format!("{}: {error}", t!("cannot_parse")))
            }
        }
    }

    pub(super) fn log_dmp_path(cells: &[String]) -> String {
        let summary = cells.get(4).map(String::as_str).unwrap_or("");
        if let Some(pos) = summary.to_ascii_lowercase().find(".dmp") {
            let bytes = summary.as_bytes();
            let mut start = pos;
            while start > 0 {
                let c = bytes[start - 1];
                if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' {
                    start -= 1;
                } else {
                    break;
                }
            }
            if start < pos {
                return crate::windows::windows_directory()
                    .join("Minidump")
                    .join(&summary[start..pos + 4])
                    .display()
                    .to_string();
            }
        }
        let ty = cells.get(1).map(String::as_str).unwrap_or("");
        if ty.contains("蓝屏") || ty.contains("崩溃转储") || ty.contains("意外关机") {
            let date: String = cells
                .get(0)
                .map(String::as_str)
                .unwrap_or("")
                .chars()
                .take(10)
                .collect();
            let parts: Vec<&str> = date.split('-').collect();
            if parts.len() == 3 && parts[0].len() >= 4 {
                let prefix = format!("{}{}{}-", parts[1], parts[2], &parts[0][2..]);
                let dir = crate::windows::windows_directory().join("Minidump");
                if let Ok(entries) = std::fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name
                            .to_ascii_lowercase()
                            .starts_with(&prefix.to_ascii_lowercase())
                            && name.to_ascii_lowercase().ends_with(".dmp")
                        {
                            return entry.path().display().to_string();
                        }
                    }
                }
            }
        }
        String::new()
    }

    pub(super) fn row_detail_window(&mut self, ui: &mut Ui<'_>, s: &mut RowDetailState) {
        let host = s.host.clone();
        if s.pending_vad.is_some() {
            use crate::services::background::{OneShotPoll, poll_slot};
            match poll_slot(&mut s.pending_vad) {
                Some(OneShotPoll::Pending) => {}
                Some(OneShotPoll::Ready(Ok(table))) => {
                    s.table = table;
                }
                Some(OneShotPoll::Ready(Err(error))) => {
                    let message =
                        t!("details_vad_query_failed", error = error.to_string()).to_string();
                    log::warn!("{message}");
                    s.detail = Some(message.clone());
                    self.notify_toast(Some(ToastMessage::warn(message)));
                }
                Some(OneShotPoll::Failed) => {
                    let message = t!("details_vad_task_failed").to_string();
                    log::warn!("{message}");
                    s.detail = Some(message.clone());
                    self.notify_toast(Some(ToastMessage::warn(message)));
                }
                None => {}
            }
        }
        if s.pending_translation.is_some() {
            use crate::services::background::{OneShotPoll, poll_slot};
            match poll_slot(&mut s.pending_translation) {
                Some(OneShotPoll::Pending) => {}
                Some(OneShotPoll::Ready(Ok(report))) => {
                    s.table = report.detail_table();
                    s.detail = Some(report.summary());
                }
                Some(OneShotPoll::Ready(Err(error))) => {
                    let message =
                        t!("address_translation_failed", error = error.to_string()).to_string();
                    log::warn!("{message}");
                    s.detail = Some(message.clone());
                    self.notify_toast(Some(ToastMessage::warn(message)));
                }
                Some(OneShotPoll::Failed) => {
                    let message = t!("address_translation_task_failed").to_string();
                    log::warn!("{message}");
                    s.detail = Some(message.clone());
                    self.notify_toast(Some(ToastMessage::warn(message)));
                }
                None => {}
            }
        }
        if s.detail.is_none() {
            self.detail_table(ui, &host, &s.table, None, true);
            return;
        }
        let table = &s.table;
        let detail = s.detail.as_mut().expect("checked above");
        ui.column().w_fill().h_fill().gap(8).children(|ui| {
            ui.column().w_fill().h(210.0).children(|ui| {
                self.detail_table_grid(ui, &host, table, None, false);
            });
            ui.text(t!("details_3")).font_semibold();
            ui.text_input(detail)
                .multiline(8)
                .read_only()
                .mono()
                .w_fill()
                .h_fill();
        });
    }
}
