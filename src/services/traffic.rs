use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// 流量统计最多保留的天数。
pub const HISTORY_DAYS: usize = 90;
/// 每天每类（进程/端点）最多保留的条目数；超出后合并到“其他”。
pub const MAX_DAILY_ENTRIES: usize = 1024;
/// 单个条目最多记录的 PID 数量。
pub const MAX_PIDS_PER_ENTRY: usize = 64;
const OTHER_KEY: &str = "__other__";
const OTHER_NAME: &str = "其他";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrafficMode {
    Process,
    Endpoint,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrafficEntry {
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub pids: BTreeSet<u32>,
    #[serde(default)]
    pub upload: u64,
    #[serde(default)]
    pub download: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrafficDay {
    #[serde(default)]
    pub processes: BTreeMap<String, TrafficEntry>,
    #[serde(default)]
    pub endpoints: BTreeMap<String, TrafficEntry>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TrafficHistory {
    #[serde(default)]
    pub days: BTreeMap<String, TrafficDay>,
    #[serde(skip)]
    revision: u64,
}

#[derive(Clone, Debug)]
pub struct TrafficRow {
    pub name: String,
    pub path: String,
    pub pids: Vec<u32>,
    pub upload: u64,
    pub download: u64,
}

pub fn history_path() -> PathBuf {
    crate::services::config::config_path().with_file_name("traffic_stats.json")
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    crate::domain::time::days_from_civil(year, month, day)
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    crate::domain::time::civil_from_days(days)
}

pub fn day_key_to_days(key: &str) -> Option<i64> {
    let mut parts = key.split('/');
    let year = parts.next()?.trim().parse::<i64>().ok()?;
    let month = parts.next()?.trim().parse::<i64>().ok()?;
    let day = parts.next()?.trim().parse::<i64>().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

pub fn days_to_day_key(days: i64) -> String {
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}/{month:02}/{day:02}")
}

pub fn short_day_label(key: &str) -> String {
    let mut parts = key.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(_), Some(month), Some(day)) => format!("{month}-{day}"),
        _ => key.to_owned(),
    }
}

fn compute_today_key() -> String {
    let ticks = crate::domain::time::system_time_to_filetime_ticks(std::time::SystemTime::now());
    crate::windows::format_local_filetime(ticks)
        .chars()
        .take(10)
        .collect()
}

/// 本地日期键（YYYY/MM/DD）；缓存 30 秒，避免每帧触发 Win32 时间转换。
pub fn today_key() -> std::sync::Arc<str> {
    static CACHE: OnceLock<Mutex<(std::sync::Arc<str>, Instant)>> = OnceLock::new();
    let cache = CACHE
        .get_or_init(|| Mutex::new((std::sync::Arc::from(compute_today_key()), Instant::now())));
    let mut guard = cache.lock().unwrap_or_else(|poison| poison.into_inner());
    if guard.1.elapsed() >= Duration::from_secs(30) {
        *guard = (std::sync::Arc::from(compute_today_key()), Instant::now());
    }
    std::sync::Arc::clone(&guard.0)
}

fn record_entry(
    map: &mut BTreeMap<String, TrafficEntry>,
    key: String,
    name: &str,
    path: &str,
    pid: u32,
    upload: u64,
    download: u64,
) {
    let target_key = if map.contains_key(&key) || map.len() < MAX_DAILY_ENTRIES - 1 {
        key
    } else {
        OTHER_KEY.to_owned()
    };
    let is_other = target_key == OTHER_KEY;
    let fallback_name = if is_other { OTHER_NAME } else { name };
    let entry = map.entry(target_key).or_insert_with(|| TrafficEntry {
        name: fallback_name.to_owned(),
        ..Default::default()
    });
    if !is_other && !name.trim().is_empty() {
        entry.name = name.to_owned();
    } else if entry.name.is_empty() {
        entry.name = fallback_name.to_owned();
    }
    if !is_other && !path.is_empty() {
        entry.path = path.to_owned();
    }
    if pid != 0 && (entry.pids.contains(&pid) || entry.pids.len() < MAX_PIDS_PER_ENTRY) {
        entry.pids.insert(pid);
    }
    entry.upload = entry.upload.saturating_add(upload);
    entry.download = entry.download.saturating_add(download);
}

impl TrafficHistory {
    pub fn load(path: &Path) -> Self {
        let contents = match fs::read_to_string(path) {
            Ok(contents) => contents,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Self::default(),
            Err(error) => {
                log::warn!("读取流量统计失败：{error}；将使用空统计");
                return Self::default();
            }
        };
        match serde_json::from_str(&contents) {
            Ok(history) => history,
            Err(error) => {
                log::warn!("流量统计文件无效：{error}；将使用空统计");
                Self::default()
            }
        }
    }

    pub fn to_json_bytes(&self) -> io::Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|error| io::Error::other(error.to_string()))
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let contents = self.to_json_bytes()?;
        crate::services::atomic_file::atomic_write(path, &contents)
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn prune(&mut self, keep_days: usize) {
        let keep = keep_days.max(1);
        let mut removed = false;
        while self.days.len() > keep {
            let Some(oldest) = self.days.keys().next().cloned() else {
                break;
            };
            self.days.remove(&oldest);
            removed = true;
        }
        if removed {
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn clear(&mut self) {
        if !self.days.is_empty() {
            self.days.clear();
            self.revision = self.revision.wrapping_add(1);
        }
    }

    pub fn record_process(
        &mut self,
        day: &str,
        pid: u32,
        name: &str,
        path: &str,
        upload: u64,
        download: u64,
    ) {
        if upload == 0 && download == 0 {
            return;
        }
        let clean_path = path.trim();
        let clean_path = if clean_path == "-" { "" } else { clean_path };
        let key = if clean_path.is_empty() {
            format!("name:{}", name.trim().to_ascii_lowercase())
        } else {
            format!("path:{}", clean_path.to_ascii_lowercase())
        };
        let day_entry = self.days.entry(day.to_owned()).or_default();
        record_entry(
            &mut day_entry.processes,
            key,
            name,
            clean_path,
            pid,
            upload,
            download,
        );
        self.revision = self.revision.wrapping_add(1);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_endpoint(
        &mut self,
        day: &str,
        pid: u32,
        remote: &str,
        port: u16,
        path: &str,
        upload: u64,
        download: u64,
    ) {
        if upload == 0 && download == 0 {
            return;
        }
        let remote = remote.trim();
        let endpoint = if remote.contains(':') {
            format!("[{remote}]:{port}")
        } else {
            format!("{remote}:{port}")
        };
        let clean_path = path.trim();
        let clean_path = if clean_path == "-" { "" } else { clean_path };
        let day_entry = self.days.entry(day.to_owned()).or_default();
        record_entry(
            &mut day_entry.endpoints,
            endpoint.clone(),
            &endpoint,
            clean_path,
            pid,
            upload,
            download,
        );
        self.revision = self.revision.wrapping_add(1);
    }

    fn entries_for<'a>(
        &self,
        day: &'a TrafficDay,
        mode: TrafficMode,
    ) -> &'a BTreeMap<String, TrafficEntry> {
        match mode {
            TrafficMode::Process => &day.processes,
            TrafficMode::Endpoint => &day.endpoints,
        }
    }

    /// 按统计周期聚合每个进程或 IP:端口的流量，按总流量降序排列。
    pub fn aggregate(&self, mode: TrafficMode, period_days: usize, today: &str) -> Vec<TrafficRow> {
        let period = period_days.max(1);
        let today_days = day_key_to_days(today).unwrap_or(0);
        let start = today_days - period as i64 + 1;
        struct Accum {
            name: String,
            path: String,
            pids: BTreeSet<u32>,
            upload: u64,
            download: u64,
        }
        let mut map: BTreeMap<String, Accum> = BTreeMap::new();
        for offset in 0..period {
            let key = days_to_day_key(start + offset as i64);
            let Some(day) = self.days.get(&key) else {
                continue;
            };
            for (entry_key, entry) in self.entries_for(day, mode) {
                let accum = map.entry(entry_key.clone()).or_insert_with(|| Accum {
                    name: entry.name.clone(),
                    path: entry.path.clone(),
                    pids: BTreeSet::new(),
                    upload: 0,
                    download: 0,
                });
                if !entry.name.trim().is_empty() {
                    accum.name = entry.name.clone();
                }
                if !entry.path.trim().is_empty() {
                    accum.path = entry.path.clone();
                }
                accum.pids.extend(entry.pids.iter().copied());
                accum.upload = accum.upload.saturating_add(entry.upload);
                accum.download = accum.download.saturating_add(entry.download);
            }
        }
        let mut rows: Vec<TrafficRow> = map
            .into_values()
            .map(|accum| TrafficRow {
                name: accum.name,
                path: accum.path,
                pids: accum.pids.into_iter().collect(),
                upload: accum.upload,
                download: accum.download,
            })
            .collect();
        rows.sort_by_cached_key(|row| {
            (
                std::cmp::Reverse(row.upload.saturating_add(row.download)),
                std::cmp::Reverse(row.upload),
                row.name.to_ascii_lowercase(),
            )
        });
        rows
    }

    /// 某一天（按 `day` 键）已记录的总上传/下载字节。
    pub fn day_totals(&self, day: &str) -> (u64, u64) {
        self.days
            .get(day)
            .map(|entry| {
                entry
                    .processes
                    .values()
                    .fold((0u64, 0u64), |(upload, download), item| {
                        (
                            upload.saturating_add(item.upload),
                            download.saturating_add(item.download),
                        )
                    })
            })
            .unwrap_or((0, 0))
    }

    /// 返回统计周期内每天的上传/下载总量（按日期升序）。
    pub fn daily_totals(
        &self,
        mode: TrafficMode,
        period_days: usize,
        today: &str,
    ) -> Vec<(String, u64, u64)> {
        let period = period_days.max(1);
        let today_days = day_key_to_days(today).unwrap_or(0);
        let start = today_days - period as i64 + 1;
        (0..period)
            .map(|offset| {
                let key = days_to_day_key(start + offset as i64);
                let (upload, download) = self
                    .days
                    .get(&key)
                    .map(|day| {
                        self.entries_for(day, mode)
                            .values()
                            .fold((0u64, 0u64), |acc, entry| {
                                (
                                    acc.0.saturating_add(entry.upload),
                                    acc.1.saturating_add(entry.download),
                                )
                            })
                    })
                    .unwrap_or((0, 0));
                (key, upload, download)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daily_entries_are_bounded_and_merge_into_other() {
        let mut history = TrafficHistory::default();
        for index in 0..(MAX_DAILY_ENTRIES + 12) {
            history.record_process(
                "2026/01/01",
                index as u32 + 1,
                &format!("proc{index}.exe"),
                &format!("C:\\proc{index}.exe"),
                1,
                2,
            );
        }
        let day = &history.days["2026/01/01"];
        assert_eq!(day.processes.len(), MAX_DAILY_ENTRIES);
        let other = day.processes.get(OTHER_KEY).expect("overflow bucket");
        assert_eq!(other.name, OTHER_NAME);
        assert_eq!(other.upload, 13);
        assert_eq!(other.download, 26);
        assert!(
            day.processes
                .values()
                .all(|entry| entry.pids.len() <= MAX_PIDS_PER_ENTRY)
        );
    }

    #[test]
    fn save_and_load_roundtrip_uses_atomic_temp_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("traffic_stats.json");
        let mut history = TrafficHistory {
            days: BTreeMap::new(),
            revision: 0,
        };
        history.record_endpoint("2026/01/01", 10, "1.1.1.1", 443, "app.exe", 5, 7);
        history.save(&path).unwrap();
        assert!(path.is_file());
        let restored = TrafficHistory::load(&path);
        let entry = restored.days["2026/01/01"]
            .endpoints
            .get("1.1.1.1:443")
            .unwrap();
        assert_eq!(entry.upload, 5);
        assert_eq!(entry.download, 7);
        let leftovers: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(leftovers.len(), 1);
    }
    #[test]
    fn revision_changes_only_on_mutation() {
        let mut history = TrafficHistory::default();
        let start = history.revision();
        history.clear();
        assert_eq!(history.revision(), start);
        history.record_process("2026/01/01", 1, "a.exe", "", 1, 2);
        assert_ne!(history.revision(), start);
        let after_record = history.revision();
        history.prune(HISTORY_DAYS);
        assert_eq!(history.revision(), after_record);
        history.clear();
        assert_ne!(history.revision(), after_record);
    }
}
