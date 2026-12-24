//! 系统信息、日志、硬件与更新检查的 headless 适配。

use serde_json::{Value, json};
use std::path::Path;

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{page_bounds, rows_page, validate_path};

pub fn system_status(mcp: Value) -> Result<Value, ToolError> {
    let elevated = crate::windows::system::desktop::elevated().unwrap_or(false);
    let to_json = |rows: Vec<(String, String)>| {
        rows.into_iter()
            .map(|(name, value)| (name, Value::String(value)))
            .collect::<serde_json::Map<String, Value>>()
    };
    Ok(json!({
        "elevated": elevated,
        "system": to_json(crate::windows::kernel::system::system_info()),
        "memory": to_json(crate::windows::kernel::system::memory_info()),
        "kernel": to_json(crate::windows::kernel::system::kernel_status()),
        "version": env!("CARGO_PKG_VERSION"),
        "mcp": mcp,
    }))
}

pub fn hardware_info() -> Result<Value, ToolError> {
    let text = crate::windows::kernel::hardware::hardware_info()?;
    Ok(json!({ "text": text }))
}

fn hardware_rows(rows: Vec<Vec<(String, String)>>) -> Value {
    let objects: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            let mut object = serde_json::Map::new();
            for (key, value) in row {
                object.insert(key, Value::String(value));
            }
            Value::Object(object)
        })
        .collect();
    json!({ "total": objects.len(), "items": objects })
}

pub fn disk_info() -> Result<Value, ToolError> {
    Ok(hardware_rows(crate::windows::kernel::hardware::disk_info()?))
}

pub fn volume_info() -> Result<Value, ToolError> {
    Ok(hardware_rows(
        crate::windows::kernel::hardware::volume_info()?,
    ))
}

pub fn partition_info() -> Result<Value, ToolError> {
    Ok(hardware_rows(
        crate::windows::kernel::hardware::partition_info()?,
    ))
}

pub fn system_logs(
    kind: &str,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let index = match kind.trim().to_ascii_lowercase().as_str() {
        "bsod" | "blue_screen" | "蓝屏" => 0usize,
        "system" | "系统" => 1,
        "security" | "安全" => 2,
        "program" | "application" | "程序" => 3,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown log kind: {other}; expected bsod/system/security/program"
            )));
        }
    };
    let rows = crate::services::log_data::collect_log(index)?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn event_log_query(channel: &str, query: &str, limit: Option<u64>) -> Result<Value, ToolError> {
    let channel = validate_path(channel, "channel")?;
    let query = if query.trim().is_empty() {
        "*"
    } else {
        query.trim()
    };
    let limit = limit.unwrap_or(200).clamp(1, 1000) as usize;
    let entries = crate::windows::kernel::event_log::query_channel(&channel, query, limit)?;
    let items: Vec<Value> = entries
        .into_iter()
        .map(|entry| {
            json!({
                "time": entry.time,
                "event_id": entry.event_id,
                "provider": entry.provider,
                "level": entry.level,
                "keywords": entry.keywords,
                "summary": entry.summary,
            })
        })
        .collect();
    Ok(json!({ "total": items.len(), "items": items }))
}

fn prefetch_json(info: &crate::windows::storage::prefetch::PrefetchInfo) -> Value {
    json!({
        "path": info.path.to_string_lossy(),
        "file_name": info.file_name,
        "executable": info.executable,
        "version": info.version,
        "hash": info.hash,
        "run_count": info.run_count,
        "run_times": info.run_times,
        "last_run": info.last_run,
        "file_size": info.file_size,
        "modified": info.modified,
    })
}

pub fn prefetch_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let list = crate::windows::storage::prefetch::list_prefetch()?;
    let total = list.len();
    let (offset, limit) = page_bounds(offset, limit);
    let items: Vec<Value> = list
        .iter()
        .skip(offset)
        .take(limit)
        .map(prefetch_json)
        .collect();
    Ok(json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "items": items,
    }))
}

pub fn prefetch_read(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let info = crate::windows::storage::prefetch::read_prefetch(Path::new(&path))?;
    Ok(prefetch_json(&info))
}

pub fn update_check() -> Result<Value, ToolError> {
    let release = crate::services::update::check_latest_release()
        .map_err(|error| ToolError::new("backend_error", error.to_string()))?;
    let current = env!("CARGO_PKG_VERSION");
    let newer = crate::services::update::is_newer_version(&release.tag, current);
    Ok(json!({
        "current": current,
        "latest": release.tag,
        "newer": newer,
        "name": release.name,
        "url": release.url,
        "published_at": release.published_at,
        "download_url": release.download_url,
        "notes": release.notes,
    }))
}

pub fn scan_report_history(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::services::system::scan_report_history();
    Ok(rows_page(&rows, offset, limit))
}

pub fn system_check_catalog() -> Result<Value, ToolError> {
    let defaults = crate::services::defaults::load();
    let groups: Vec<Value> = defaults
        .collect_tree
        .iter()
        .map(|group| {
            json!({
                "name": group.name,
                "items": group
                    .items
                    .iter()
                    .map(|item| json!({"name": item.name, "checked": item.checked}))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({ "groups": groups }))
}

fn resolve_check_selection(
    selected: Option<&[(String, Vec<String>)]>,
) -> Vec<(String, Vec<String>)> {
    if let Some(selected) = selected
        && !selected.is_empty()
    {
        return selected
            .iter()
            .map(|(category, items)| (category.clone(), items.clone()))
            .collect();
    }
    let defaults = crate::services::defaults::load();
    defaults
        .collect_tree
        .iter()
        .map(|group| {
            let items: Vec<String> = group
                .items
                .iter()
                .filter(|item| item.checked)
                .map(|item| item.name.clone())
                .collect();
            (group.name.clone(), items)
        })
        .filter(|(_, items)| !items.is_empty())
        .collect()
}

pub fn system_check_collect(
    selected: Option<&[(String, Vec<String>)]>,
    cancel: &crate::services::background::CancelToken,
) -> Result<Value, ToolError> {
    let selection = resolve_check_selection(selected);
    if selection.is_empty() {
        return Err(ToolError::invalid("no system check items selected"));
    }
    let progress = std::sync::Arc::new(std::sync::Mutex::new(
        crate::services::system::CollectProgress::default(),
    ));
    let outcome = crate::services::system::collect_with_progress(
        &selection,
        progress,
        None,
        None,
        cancel.clone(),
    );
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("system check cancelled"));
    }
    let value = outcome.json_value();
    if let Some(sections) = value.get("sections").and_then(Value::as_array)
        && sections.is_empty()
    {
        return Err(ToolError::invalid("no system check items selected"));
    }
    Ok(value)
}

pub fn system_check_export(
    selected: Option<&[(String, Vec<String>)]>,
    format: Option<&str>,
    path: Option<&str>,
    cancel: &crate::services::background::CancelToken,
) -> Result<Value, ToolError> {
    let selection = resolve_check_selection(selected);
    if selection.is_empty() {
        return Err(ToolError::invalid("no system check items selected"));
    }
    let progress = std::sync::Arc::new(std::sync::Mutex::new(
        crate::services::system::CollectProgress::default(),
    ));
    let outcome = crate::services::system::collect_with_progress(
        &selection,
        progress,
        None,
        None,
        cancel.clone(),
    );
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("system check export cancelled"));
    }
    let format = format.unwrap_or("json").trim().to_ascii_lowercase();
    let (extension, content) = match format.as_str() {
        "text" | "txt" => ("txt", outcome.text_report()),
        "json" => ("json", outcome.json_report()),
        "html" | "htm" => ("html", outcome.html_report()),
        other => {
            return Err(ToolError::invalid(format!(
                "unknown export format: {other}; expected text/json/html"
            )));
        }
    };
    let destination = match path {
        Some(path) if !path.trim().is_empty() => validate_path(path, "path")?,
        _ => crate::services::system::report_dir()
            .join(format!(
                "OpenSysView-Report-{}.{}",
                crate::services::system::timestamp(),
                extension
            ))
            .display()
            .to_string(),
    };
    crate::services::atomic_file::atomic_write(
        std::path::Path::new(&destination),
        content.as_bytes(),
    )
    .map_err(|error| ToolError::from_io("write system check report", error))?;
    Ok(json!({
        "path": destination,
        "format": format,
        "bytes": content.len(),
        "written": true,
    }))
}

fn load_traffic_history_cached(
    path: &std::path::Path,
) -> std::sync::Arc<crate::services::traffic::TrafficHistory> {
    type Cache = Option<(
        std::path::PathBuf,
        u64,
        u64,
        std::sync::Arc<crate::services::traffic::TrafficHistory>,
    )>;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Cache>> = std::sync::OnceLock::new();
    let metadata = std::fs::metadata(path).ok();
    let len = metadata.as_ref().map(|meta| meta.len()).unwrap_or(0);
    let modified = metadata
        .and_then(|meta| meta.modified().ok())
        .map(crate::domain::time::system_time_to_filetime_ticks)
        .unwrap_or(0);
    let cached = {
        let guard = CACHE
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        guard
            .as_ref()
            .filter(|(cached_path, cached_len, cached_modified, _)| {
                cached_path == path && *cached_len == len && *cached_modified == modified
            })
            .map(|(_, _, _, history)| std::sync::Arc::clone(history))
    };
    if let Some(history) = cached {
        return history;
    }
    let history = std::sync::Arc::new(crate::services::traffic::TrafficHistory::load(path));
    {
        let mut guard = CACHE
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *guard = Some((
            path.to_path_buf(),
            len,
            modified,
            std::sync::Arc::clone(&history),
        ));
    }
    history
}

pub fn traffic_history(
    mode: Option<&str>,
    period_days: Option<u32>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let mode = match mode
        .unwrap_or("process")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "process" | "processes" => crate::services::traffic::TrafficMode::Process,
        "endpoint" | "endpoints" | "remote" => crate::services::traffic::TrafficMode::Endpoint,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown traffic mode: {other}; expected process/endpoint"
            )));
        }
    };
    let period_days = period_days
        .unwrap_or(7)
        .clamp(1, crate::services::traffic::HISTORY_DAYS as u32) as usize;
    let path = crate::services::traffic::history_path();
    let history = load_traffic_history_cached(&path);
    let today = crate::services::traffic::today_key();
    let rows = history.aggregate(mode, period_days, &today);
    let total = rows.len();
    let (offset, limit) = page_bounds(offset, limit);
    let items: Vec<Value> = rows
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|row| {
            json!({
                "name": row.name,
                "path": row.path,
                "pids": row.pids,
                "upload": row.upload,
                "download": row.download,
            })
        })
        .collect();
    let daily: Vec<Value> = history
        .daily_totals(mode, period_days, &today)
        .into_iter()
        .map(|(day, upload, download)| json!({"day": day, "upload": upload, "download": download}))
        .collect();
    Ok(json!({
        "path": path.display().to_string(),
        "mode": match mode {
            crate::services::traffic::TrafficMode::Process => "process",
            crate::services::traffic::TrafficMode::Endpoint => "endpoint",
        },
        "period_days": period_days,
        "today": today,
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": items,
        "daily": daily,
    }))
}

/// Reads traffic statistics from the connection cache published by the process sampler.
/// No extra sampling or ESTATS queries are performed.
pub fn traffic_collect() -> Result<Value, ToolError> {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    use crate::windows::process::process::{TcpConnectionKey, connection_traffic_snapshot};

    let snapshot = connection_traffic_snapshot();
    struct ProcessStats {
        name: String,
        path: String,
        pids: std::collections::BTreeSet<u32>,
        upload: u64,
        download: u64,
        upload_rate: f64,
        download_rate: f64,
    }
    struct EndpointStats {
        remote: String,
        port: u16,
        path: String,
        pids: std::collections::BTreeSet<u32>,
        upload: u64,
        download: u64,
        upload_rate: f64,
        download_rate: f64,
    }
    let mut path_cache: BTreeMap<u32, String> = BTreeMap::new();
    let mut process_map: BTreeMap<u32, ProcessStats> = BTreeMap::new();
    let mut endpoint_map: BTreeMap<String, EndpointStats> = BTreeMap::new();
    let mut total_upload = 0u64;
    let mut total_download = 0u64;
    let mut total_upload_rate = 0.0f64;
    let mut total_download_rate = 0.0f64;
    for (key, stats) in &snapshot {
        let (pid, remote, port) = match key {
            TcpConnectionKey::V4 {
                instance,
                remote_addr,
                remote_port,
                ..
            } => (
                instance.0,
                Ipv4Addr::from(remote_addr.to_ne_bytes()).to_string(),
                u16::from_be(*remote_port),
            ),
            TcpConnectionKey::V6 {
                instance,
                remote_addr,
                remote_port,
                ..
            } => (
                instance.0,
                Ipv6Addr::from(*remote_addr).to_string(),
                u16::from_be(*remote_port),
            ),
        };
        let path = path_cache
            .entry(pid)
            .or_insert_with(|| {
                let path =
                    crate::windows::process::process_ops::process_path(pid).unwrap_or_default();
                if path == "-" { String::new() } else { path }
            })
            .clone();
        let name = std::path::Path::new(&path)
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_owned)
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| format!("PID {pid}"));
        let process = process_map.entry(pid).or_insert_with(|| ProcessStats {
            name: name.clone(),
            path: path.clone(),
            pids: std::collections::BTreeSet::from([pid]),
            upload: 0,
            download: 0,
            upload_rate: 0.0,
            download_rate: 0.0,
        });
        if process.path.is_empty() && !path.is_empty() {
            process.path = path.clone();
        }
        process.upload = process.upload.saturating_add(stats.sent_total);
        process.download = process.download.saturating_add(stats.received_total);
        process.upload_rate += stats.sent_rate;
        process.download_rate += stats.received_rate;

        let key = format!("{remote}:{port}");
        let endpoint = endpoint_map.entry(key).or_insert_with(|| EndpointStats {
            remote: remote.clone(),
            port,
            path: path.clone(),
            pids: std::collections::BTreeSet::new(),
            upload: 0,
            download: 0,
            upload_rate: 0.0,
            download_rate: 0.0,
        });
        if endpoint.path.is_empty() && !path.is_empty() {
            endpoint.path = path.clone();
        }
        endpoint.pids.insert(pid);
        endpoint.upload = endpoint.upload.saturating_add(stats.sent_total);
        endpoint.download = endpoint.download.saturating_add(stats.received_total);
        endpoint.upload_rate += stats.sent_rate;
        endpoint.download_rate += stats.received_rate;

        total_upload = total_upload.saturating_add(stats.sent_total);
        total_download = total_download.saturating_add(stats.received_total);
        total_upload_rate += stats.sent_rate;
        total_download_rate += stats.received_rate;
    }
    let mut processes: Vec<ProcessStats> = process_map.into_values().collect();
    processes.sort_by(|a, b| {
        (b.upload.saturating_add(b.download))
            .cmp(&a.upload.saturating_add(a.download))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.path.cmp(&b.path))
    });
    let mut endpoints: Vec<EndpointStats> = endpoint_map.into_values().collect();
    endpoints.sort_by(|a, b| {
        (b.upload.saturating_add(b.download))
            .cmp(&a.upload.saturating_add(a.download))
            .then_with(|| a.remote.cmp(&b.remote))
            .then_with(|| a.port.cmp(&b.port))
    });
    let process_rows: Vec<Value> = processes
        .iter()
        .map(|item| {
            json!({
                "name": item.name,
                "path": item.path,
                "pids": item.pids.iter().copied().collect::<Vec<_>>(),
                "upload": item.upload,
                "download": item.download,
                "upload_rate": item.upload_rate,
                "download_rate": item.download_rate,
            })
        })
        .collect();
    let endpoint_rows: Vec<Value> = endpoints
        .iter()
        .map(|item| {
            json!({
                "remote": item.remote,
                "port": item.port,
                "path": item.path,
                "pids": item.pids.iter().copied().collect::<Vec<_>>(),
                "upload": item.upload,
                "download": item.download,
                "upload_rate": item.upload_rate,
                "download_rate": item.download_rate,
            })
        })
        .collect();
    Ok(json!({
        "source": "cache",
        "connection_count": snapshot.len(),
        "total_upload": total_upload,
        "total_download": total_download,
        "upload_rate": total_upload_rate,
        "download_rate": total_download_rate,
        "processes": process_rows,
        "endpoints": endpoint_rows,
        "note": if snapshot.is_empty() {
            Value::String("traffic cache is empty; OpenSysView process refresh may be paused or has not sampled yet".into())
        } else {
            Value::Null
        },
    }))
}
