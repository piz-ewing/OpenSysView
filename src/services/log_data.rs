//! 日志分析页真实数据采集：蓝屏/系统/安全事件日志与 Prefetch 程序日志。
use crate::application::error::BackendError;
use cpui::t;
use std::time::SystemTime;

use crate::windows::kernel::event_log::{EventLogEntry, query_channel};
use crate::windows::storage::prefetch::{PrefetchInfo, list_prefetch, prefetch_dir};

pub const LOG_KEYS: [&str; 4] = ["logBsod", "logSystem", "logSecurity", "logProgram"];

pub fn collect_log(index: usize) -> Result<Vec<Vec<String>>, BackendError> {
    match index {
        0 => collect_bsod(),
        1 => collect_system(),
        2 => collect_security(),
        3 => collect_program(),
        _ => Err(BackendError::other("未知日志类型")),
    }
}

fn format_ticks(ticks: u64) -> String {
    if ticks == 0 {
        return "-".to_owned();
    }
    crate::windows::format_local_filetime_dash(ticks)
}

fn system_time_to_ticks(time: SystemTime) -> u64 {
    crate::domain::time::system_time_to_filetime_ticks(time)
}

fn summary_or_dash(entry: &EventLogEntry) -> String {
    if entry.summary.trim().is_empty() {
        "-".to_owned()
    } else {
        entry.summary.clone()
    }
}

fn is_wer_bugcheck(entry: &EventLogEntry) -> bool {
    entry
        .provider
        .eq_ignore_ascii_case("Microsoft-Windows-WER-SystemErrorReporting")
}

fn collect_bsod() -> Result<Vec<Vec<String>>, BackendError> {
    let mut rows = Vec::new();
    let mut first_error = None;
    let query = "*[System[(EventID=41 or EventID=6008 or EventID=1001)]]";
    match query_channel("System", query, 300) {
        Ok(events) => {
            for entry in events {
                let kind = match entry.event_id {
                    6008 => t!("log_kind_unexpected_shutdown"),
                    41 => t!("log_kind_kernel_power"),
                    1001 if is_wer_bugcheck(&entry) => t!("log_kind_blue_screen"),
                    _ => continue,
                };
                rows.push(vec![
                    entry.time.clone(),
                    kind.to_string(),
                    entry.event_id.to_string(),
                    entry.provider.clone(),
                    summary_or_dash(&entry),
                ]);
            }
        }
        Err(error) => {
            log::warn!("读取蓝屏日志事件失败：{error}");
            first_error = Some(error);
        }
    }
    match collect_minidumps() {
        Ok(dumps) => rows.extend(dumps),
        Err(error) => {
            log::warn!("读取转储文件目录失败：{error}");
            if first_error.is_none() {
                first_error = Some(error);
            }
        }
    }
    rows.sort_by(|left, right| right[0].cmp(&left[0]));
    if rows.is_empty()
        && let Some(error) = first_error
    {
        return Err(error);
    }
    Ok(rows)
}

fn collect_minidumps() -> Result<Vec<Vec<String>>, BackendError> {
    let dir = crate::windows::windows_directory().join("Minidump");
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(BackendError::other(format!("{}: {error}", dir.display()))),
    };
    let mut rows = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_dmp = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("dmp"));
        if !is_dmp {
            continue;
        }
        let modified = entry
            .metadata()
            .ok()
            .and_then(|meta| meta.modified().ok())
            .map(system_time_to_ticks)
            .unwrap_or(0);
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
            .to_owned();
        rows.push(vec![
            format_ticks(modified),
            t!("log_kind_crash_dump").to_string(),
            "-".to_owned(),
            t!("log_source_dump_file").to_string(),
            name,
        ]);
    }
    Ok(rows)
}

fn collect_system() -> Result<Vec<Vec<String>>, BackendError> {
    let events = query_channel("System", "*", 500)?;
    Ok(events
        .into_iter()
        .map(|entry| event_row(&entry, false))
        .collect())
}

fn collect_security() -> Result<Vec<Vec<String>>, BackendError> {
    let events = query_channel("Security", "*", 500).map_err(|error| {
        log::warn!("读取安全日志失败：{error}");
        error
    })?;
    Ok(events
        .into_iter()
        .map(|entry| event_row(&entry, true))
        .collect())
}

fn event_row(entry: &EventLogEntry, security: bool) -> Vec<String> {
    vec![
        entry.time.clone(),
        event_kind_label(entry, security),
        entry.event_id.to_string(),
        entry.provider.clone(),
        summary_or_dash(entry),
    ]
}

fn event_kind_label(entry: &EventLogEntry, security: bool) -> String {
    let label = match entry.event_id {
        6008 => t!("log_kind_unexpected_shutdown"),
        41 => t!("log_kind_kernel_power"),
        1001 if is_wer_bugcheck(entry) => t!("log_kind_blue_screen"),
        6005 => t!("log_kind_log_started"),
        6006 => t!("log_kind_log_stopped"),
        7045 => t!("log_kind_service_installed"),
        7040 | 7036 => t!("log_kind_service_state"),
        4624 => t!("log_kind_logon_success"),
        4625 => t!("log_kind_logon_failed"),
        4634 | 4647 => t!("log_kind_logoff"),
        4720 => t!("log_kind_account_created"),
        4722 => t!("log_kind_account_enabled"),
        4725 => t!("log_kind_account_disabled"),
        4726 => t!("log_kind_account_deleted"),
        1102 => t!("log_kind_audit_cleared"),
        _ => {
            if entry.keywords & 0x0020_0000_0000_0000 != 0 {
                t!("log_kind_audit_success")
            } else if entry.keywords & 0x0010_0000_0000_0000 != 0 {
                t!("log_kind_audit_failure")
            } else if security && entry.level == 0 {
                t!("log_kind_information")
            } else {
                match entry.level {
                    1 => t!("log_kind_critical"),
                    2 => t!("log_kind_error"),
                    3 => t!("log_kind_warning"),
                    _ => t!("log_kind_information"),
                }
            }
        }
    };
    label.to_string()
}

fn collect_program() -> Result<Vec<Vec<String>>, BackendError> {
    let list = list_prefetch().map_err(|error| {
        log::warn!("读取程序日志（Prefetch）失败：{error}");
        error
    })?;
    Ok(list.iter().map(program_row).collect())
}

fn program_row(info: &PrefetchInfo) -> Vec<String> {
    let path = if info.path.as_os_str().is_empty() {
        prefetch_dir().join(&info.file_name).display().to_string()
    } else {
        info.path.display().to_string()
    };
    vec![
        format_ticks(info.last_run),
        t!("log_kind_program_start").to_string(),
        info.executable.clone(),
        prefetch_version_label(info.version),
        if info.run_count == 0 {
            "-".to_owned()
        } else {
            info.run_count.to_string()
        },
        format!("{:08X}", info.hash),
        format!("{:.1} KB", info.file_size as f64 / 1024.0),
        info.file_name.clone(),
        path,
    ]
}

fn prefetch_version_label(version: u32) -> String {
    match version {
        17 => "17 (Windows XP)".to_owned(),
        23 => "23 (Windows Vista/7)".to_owned(),
        26 => "26 (Windows 8/8.1)".to_owned(),
        30 => "30 (Windows 10)".to_owned(),
        31 => "31 (Windows 10/11)".to_owned(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn program_row_maps_prefetch_fields_to_table_columns() {
        let info = PrefetchInfo {
            path: std::path::PathBuf::from(r"C:\Windows\Prefetch\NOTEPAD.EXE-12345678.pf"),
            file_name: "NOTEPAD.EXE-12345678.pf".into(),
            executable: "NOTEPAD.EXE".into(),
            version: 31,
            hash: 0x1234_5678,
            run_count: 7,
            run_times: vec![133_800_000_000_000_000],
            last_run: 133_800_000_000_000_000,
            file_size: 2048,
            modified: 133_800_000_000_000_000,
        };
        let row = program_row(&info);
        assert_eq!(row.len(), 9);
        assert_eq!(row[2], "NOTEPAD.EXE");
        assert_eq!(row[3], "31 (Windows 10/11)");
        assert_eq!(row[4], "7");
        assert_eq!(row[5], "12345678");
        assert_eq!(row[6], "2.0 KB");
        assert_eq!(row[7], "NOTEPAD.EXE-12345678.pf");
        assert!(row[8].ends_with("NOTEPAD.EXE-12345678.pf"));
    }
}
