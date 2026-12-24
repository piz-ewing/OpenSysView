//! 垃圾清理：扫描内置/自定义目录与回收站，并在后台线程中删除扫描结果。
//!
//! 行为与参考实现的清理器保持一致：
//! - 内置目录来自 `GetJunkDirs()`（Temp、Recent、Chrome Cache）；
//! - 自定义目录按扩展名过滤（`;` 或 `,` 分隔，支持 `*.tmp`、`.tmp`、`tmp` 形式）；
//! - 回收站通过 `SHQueryRecycleBinW` 查询、`SHEmptyRecycleBinW` 清空。

use crate::services::background::OneShot;
use crate::windows::expand_windows_env;
use simplematch::{Options, dowild_with};
use std::fs;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use windows_sys::Win32::UI::Shell::{
    SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHEmptyRecycleBinW, SHQUERYRBINFO,
    SHQueryRecycleBinW,
};

const BUILTIN_JUNK_DIRS: [&str; 6] = [
    "%Temp%",
    "%windir%\\Temp",
    "%AppData%\\Microsoft\\Windows\\Recent",
    "%AppData%\\Microsoft\\Office\\Recent",
    "%LocalAppData%\\Google\\Chrome\\User Data\\Default\\Cache",
    "%LocalAppData%\\Google\\Chrome\\User Data\\Default\\Code Cache",
];

const RECYCLE_BIN_DIR: &str = "RecycleBin";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanTaskKind {
    Scan,
    Clean,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JunkKind {
    BuiltinDir,
    CustomDir,
    RecycleBin,
}

pub struct ActiveCleanTask {
    pub kind: CleanTaskKind,
    pub job: OneShot<Result<CleanOutcome, crate::application::error::AppError>>,
}

pub enum CleanOutcome {
    Scanned(Vec<JunkCluster>),
    Cleaned(CleanResult),
}

#[derive(Clone, Debug, Default)]
pub struct CleanReport {
    pub clusters: usize,
    pub entries: u64,
    pub bytes: u64,
    pub failures: u64,
    pub permission_denied: u64,
}

pub struct CleanResult {
    pub report: CleanReport,
    pub remaining: Vec<JunkCluster>,
    pub cancelled: bool,
}

#[derive(Clone, Debug)]
struct JunkEntry {
    path: PathBuf,
    is_dir: bool,
    size: u64,
}

#[derive(Clone, Debug)]
pub struct JunkCluster {
    pub kind: JunkKind,
    pub dir: String,
    pub file_count: u64,
    pub size: u64,
    permission_denied: u64,
    failure_count: u64,
    items: Vec<JunkEntry>,
}

impl JunkCluster {
    pub fn is_recycle_bin(&self) -> bool {
        self.kind == JunkKind::RecycleBin
    }

    pub fn has_permission_denied(&self) -> bool {
        self.permission_denied > 0
    }

    pub fn has_failures(&self) -> bool {
        self.failure_count > 0
    }
}

fn is_permission_error(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::PermissionDenied) || error.raw_os_error() == Some(1314)
}

fn hr_permission_denied(hr: i32) -> bool {
    hr == 0x80070005_u32 as i32
}

fn builtin_junk_dirs() -> Vec<PathBuf> {
    BUILTIN_JUNK_DIRS
        .iter()
        .map(|pattern| expand_windows_env(pattern))
        .filter(|dir| !dir.trim().is_empty())
        .map(PathBuf::from)
        .collect()
}

fn parse_custom_paths(input: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in input.lines() {
        let line = line.trim().trim_matches('"');
        if line.is_empty() {
            continue;
        }
        let expanded = expand_windows_env(line);
        let path = PathBuf::from(expanded.trim());
        if path.as_os_str().is_empty() {
            continue;
        }
        let duplicated = paths.iter().any(|existing: &PathBuf| {
            existing
                .to_string_lossy()
                .eq_ignore_ascii_case(&path.to_string_lossy())
        });
        if !duplicated {
            paths.push(path);
        }
    }
    paths
}

fn parse_patterns(input: &str) -> Vec<String> {
    input
        .split([';', ',', '\n'])
        .map(|pattern| pattern.trim().to_ascii_lowercase())
        .filter(|pattern| !pattern.is_empty())
        .collect()
}

fn glob_match(pattern: &str, text: &str) -> bool {
    dowild_with(
        pattern.as_bytes(),
        text.as_bytes(),
        Options::default().case_insensitive(true),
    )
}

fn matches_filter(file_name: &str, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let name = file_name.to_ascii_lowercase();
    let ext = name.rsplit_once('.').map(|(_, ext)| ext).unwrap_or("");
    patterns.iter().any(|pattern| {
        if pattern == "*" || pattern == "*.*" {
            return true;
        }
        if let Some(rest) = pattern.strip_prefix("*.") {
            return ext == rest;
        }
        if let Some(rest) = pattern.strip_prefix('.') {
            return ext == rest;
        }
        if pattern.contains('*') || pattern.contains('?') {
            return glob_match(pattern, &name);
        }
        ext == pattern.trim_start_matches('.') || name == *pattern
    })
}

fn collect_tree(
    root: &Path,
    include_dirs: bool,
    patterns: &[String],
    items: &mut Vec<JunkEntry>,
    permission_denied: &mut u64,
    cancelled: &dyn Fn() -> bool,
) -> bool {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if cancelled() {
            return true;
        }
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) => {
                if is_permission_error(&error) {
                    *permission_denied += 1;
                }
                if error.kind() != ErrorKind::NotFound {
                    log::warn!("Cleaner cannot read: {error}");
                }
                continue;
            }
        };
        for entry in entries {
            if cancelled() {
                return true;
            }
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    if is_permission_error(&error) {
                        *permission_denied += 1;
                    }
                    continue;
                }
            };
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(error) => {
                    if is_permission_error(&error) {
                        *permission_denied += 1;
                    }
                    continue;
                }
            };
            let file_type = meta.file_type();
            // 不跟随符号链接/目录联接，避免清理时越过目标目录误删。
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                if include_dirs {
                    items.push(JunkEntry {
                        path: path.clone(),
                        is_dir: true,
                        size: 0,
                    });
                }
                stack.push(path);
            } else if file_type.is_file() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if include_dirs || matches_filter(&name, patterns) {
                    items.push(JunkEntry {
                        path,
                        is_dir: false,
                        size: meta.len(),
                    });
                }
            }
        }
    }
    false
}

fn build_cluster(kind: JunkKind, path: &Path, items: Vec<JunkEntry>) -> JunkCluster {
    let size = items.iter().map(|item| item.size).sum();
    let file_count = items.len() as u64;
    JunkCluster {
        kind,
        dir: path.to_string_lossy().into_owned(),
        file_count,
        size,
        permission_denied: 0,
        failure_count: 0,
        items,
    }
}

fn scan_directory_cluster(
    kind: JunkKind,
    path: &Path,
    include_dirs: bool,
    patterns: &[String],
    cancelled: &dyn Fn() -> bool,
) -> (Option<JunkCluster>, bool) {
    if cancelled() {
        return (None, true);
    }
    let mut permission_denied = 0u64;
    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return (None, false),
        Err(error) if is_permission_error(&error) => permission_denied = 1,
        Err(_) => return (None, false),
    }
    let mut items = Vec::new();
    let mut was_cancelled = false;
    if permission_denied == 0 {
        was_cancelled = collect_tree(
            path,
            include_dirs,
            patterns,
            &mut items,
            &mut permission_denied,
            cancelled,
        );
    }
    if was_cancelled {
        return (None, true);
    }
    let mut cluster = build_cluster(kind, path, items);
    cluster.permission_denied = permission_denied;
    (Some(cluster), false)
}

fn query_recycle_bin() -> Option<(u64, u64)> {
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        ..Default::default()
    };
    let hr = unsafe { SHQueryRecycleBinW(std::ptr::null(), &mut info) };
    if hr >= 0 {
        Some((info.i64NumItems.max(0) as u64, info.i64Size.max(0) as u64))
    } else {
        log::warn!("SHQueryRecycleBinW failed");
        None
    }
}

#[allow(dead_code)]
pub fn scan_junks(
    include_custom: bool,
    include_builtin: bool,
    custom_paths: &str,
    custom_exts: &str,
) -> Vec<JunkCluster> {
    scan_junks_cancellable(
        include_custom,
        include_builtin,
        custom_paths,
        custom_exts,
        &|| false,
    )
    .0
}

pub fn scan_junks_cancellable(
    include_custom: bool,
    include_builtin: bool,
    custom_paths: &str,
    custom_exts: &str,
    cancelled: &dyn Fn() -> bool,
) -> (Vec<JunkCluster>, bool) {
    let mut clusters = Vec::new();
    if include_custom {
        let patterns = parse_patterns(custom_exts);
        for path in parse_custom_paths(custom_paths) {
            if cancelled() {
                return (clusters, true);
            }
            // 与参考实现一致：未配置扩展名过滤时整个目录内容都视为可清理项。
            let (cluster, was_cancelled) = scan_directory_cluster(
                JunkKind::CustomDir,
                &path,
                patterns.is_empty(),
                &patterns,
                cancelled,
            );
            if was_cancelled {
                return (clusters, true);
            }
            let Some(cluster) = cluster else {
                log::warn!("Cleaner custom path is not a directory");
                continue;
            };
            log::info!("Cleaner scanned custom path");
            clusters.push(cluster);
        }
    }
    if include_builtin {
        for path in builtin_junk_dirs() {
            if cancelled() {
                return (clusters, true);
            }
            let (cluster, was_cancelled) =
                scan_directory_cluster(JunkKind::BuiltinDir, &path, true, &[], cancelled);
            if was_cancelled {
                return (clusters, true);
            }
            let Some(cluster) = cluster else {
                continue;
            };
            log::info!("Cleaner scanned builtin path");
            clusters.push(cluster);
        }
        if let Some((num_items, size)) = query_recycle_bin() {
            clusters.push(JunkCluster {
                kind: JunkKind::RecycleBin,
                dir: RECYCLE_BIN_DIR.to_owned(),
                file_count: num_items,
                size,
                permission_denied: 0,
                failure_count: 0,
                items: Vec::new(),
            });
        }
    }
    (clusters, false)
}

fn path_depth(path: &Path) -> usize {
    path.components().count()
}

#[allow(dead_code)]
pub fn clean_junks(clusters: Vec<JunkCluster>) -> CleanResult {
    clean_junks_cancellable(clusters, &|| false)
}

pub fn clean_junks_cancellable(
    clusters: Vec<JunkCluster>,
    cancelled: &dyn Fn() -> bool,
) -> CleanResult {
    let mut report = CleanReport::default();
    let mut remaining = Vec::new();
    let mut was_cancelled = false;
    'clusters: for mut cluster in clusters {
        if cancelled() {
            was_cancelled = true;
            remaining.push(cluster);
            break;
        }
        report.clusters += 1;
        if cluster.is_recycle_bin() {
            cluster.permission_denied = 0;
            cluster.failure_count = 0;
            let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
            let hr = unsafe { SHEmptyRecycleBinW(std::ptr::null_mut(), std::ptr::null(), flags) };
            if hr >= 0 {
                report.entries += cluster.file_count;
                report.bytes += cluster.size;
            } else {
                report.failures += 1;
                cluster.failure_count += 1;
                if hr_permission_denied(hr) {
                    cluster.permission_denied += 1;
                    report.permission_denied += 1;
                }
                log::error!("SHEmptyRecycleBinW failed");
                remaining.push(cluster);
            }
            continue;
        }
        if cluster.items.is_empty() {
            if cluster.permission_denied > 0 {
                remaining.push(cluster);
            }
            continue;
        }
        let scan_permission_denied = cluster.permission_denied;
        cluster.permission_denied = 0;
        cluster.failure_count = 0;
        let mut items = std::mem::take(&mut cluster.items);
        // 先删深层项，再删父目录，避免父目录仍非空导致删除失败。
        items.sort_by_key(|item| std::cmp::Reverse(path_depth(&item.path)));
        let mut failed_items = Vec::new();
        let mut iter = items.into_iter();
        for item in iter.by_ref() {
            if cancelled() {
                was_cancelled = true;
                failed_items.extend(iter);
                break;
            }
            let result = if item.is_dir {
                fs::remove_dir(&item.path)
            } else {
                fs::remove_file(&item.path)
            };
            match result {
                Ok(()) => {
                    report.entries += 1;
                    report.bytes += item.size;
                }
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => {
                    report.failures += 1;
                    cluster.failure_count += 1;
                    if is_permission_error(&error) {
                        cluster.permission_denied += 1;
                        report.permission_denied += 1;
                    }
                    log::error!("Cleaner failed to remove: {error}");
                    failed_items.push(item);
                }
            }
        }
        if !failed_items.is_empty() {
            if scan_permission_denied > 0 && cluster.permission_denied == 0 {
                cluster.permission_denied = scan_permission_denied;
            }
            cluster.file_count = failed_items.len() as u64;
            cluster.size = failed_items.iter().map(|item| item.size).sum();
            cluster.items = failed_items;
            remaining.push(cluster);
        }
        if was_cancelled {
            break 'clusters;
        }
    }
    CleanResult {
        report,
        remaining,
        cancelled: was_cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "opensysview-cleaner-{name}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn extension_patterns_accept_wildcards_and_bare_suffixes() {
        let patterns = parse_patterns(" *.TMP ; .log, bak ; temp* ");
        assert_eq!(patterns, ["*.tmp", ".log", "bak", "temp*"]);
        assert!(matches_filter("a.tmp", &patterns));
        assert!(matches_filter("A.LOG", &patterns));
        assert!(matches_filter("x.bak", &patterns));
        assert!(matches_filter("TempFile", &patterns));
        assert!(!matches_filter("notes.txt", &patterns));
        assert!(matches_filter("anything.bin", &[]));
    }

    #[test]
    fn custom_scan_and_clean_remove_only_matching_files() {
        let dir = TempDir::new("custom");
        let root = &dir.0;
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("a.tmp"), vec![0u8; 10]).unwrap();
        fs::write(root.join("b.log"), vec![0u8; 5]).unwrap();
        fs::write(root.join("c.txt"), vec![0u8; 7]).unwrap();
        fs::write(root.join("sub").join("d.tmp"), vec![0u8; 3]).unwrap();
        fs::write(root.join("sub").join("e.bak"), vec![0u8; 4]).unwrap();

        let root_text = root.to_string_lossy().into_owned();
        let clusters = scan_junks(true, false, &root_text, "*.tmp;*.log");
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].kind, JunkKind::CustomDir);
        assert_eq!(clusters[0].file_count, 3);
        assert_eq!(clusters[0].size, 18);

        let cleaned = clean_junks(clusters);
        assert!(cleaned.remaining.is_empty());
        let report = cleaned.report;
        assert_eq!(report.clusters, 1);
        assert_eq!(report.entries, 3);
        assert_eq!(report.bytes, 18);
        assert_eq!(report.failures, 0);
        assert!(!root.join("a.tmp").exists());
        assert!(!root.join("b.log").exists());
        assert!(!root.join("sub").join("d.tmp").exists());
        assert!(root.exists());
        assert!(root.join("c.txt").exists());
        assert!(root.join("sub").join("e.bak").exists());
    }

    #[test]
    fn custom_scan_without_filter_removes_subdirectories_and_keeps_root() {
        let dir = TempDir::new("custom-all");
        let root = &dir.0;
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub").join("any.bin"), vec![0u8; 4]).unwrap();
        fs::write(root.join("plain.txt"), vec![0u8; 2]).unwrap();

        let root_text = root.to_string_lossy().into_owned();
        let clusters = scan_junks(true, false, &root_text, "");
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].file_count, 3);
        assert_eq!(clusters[0].size, 6);
        let cleaned = clean_junks(clusters);
        assert!(cleaned.remaining.is_empty());
        let report = cleaned.report;
        assert_eq!(report.entries, 3);
        assert_eq!(report.bytes, 6);
        assert!(root.exists());
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    }

    #[test]
    fn permission_errors_are_classified() {
        assert!(is_permission_error(&io::Error::from_raw_os_error(5)));
        assert!(is_permission_error(&io::Error::from_raw_os_error(1314)));
        assert!(is_permission_error(&io::Error::new(
            ErrorKind::PermissionDenied,
            "denied"
        )));
        assert!(!is_permission_error(&io::Error::from_raw_os_error(32)));
        assert!(hr_permission_denied(0x80070005_u32 as i32));
        assert!(!hr_permission_denied(0));
    }

    #[cfg(windows)]
    #[test]
    fn clean_retains_and_marks_readonly_directory_as_permission_denied() {
        let dir = TempDir::new("readonly");
        let root = &dir.0;
        let locked = root.join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::write(locked.join("inside.txt"), vec![0u8; 4]).unwrap();
        let mut permissions = fs::metadata(&locked).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&locked, permissions).unwrap();

        let root_text = root.to_string_lossy().into_owned();
        let clusters = scan_junks(true, false, &root_text, "");
        assert_eq!(clusters.len(), 1);
        let mut cleaned = clean_junks(clusters);
        assert_eq!(cleaned.report.clusters, 1);
        assert!(cleaned.report.failures >= 1);
        assert!(cleaned.report.permission_denied >= 1);
        assert_eq!(cleaned.remaining.len(), 1);
        assert!(cleaned.remaining[0].has_permission_denied());
        assert!(locked.exists());

        let mut permissions = fs::metadata(&locked).unwrap().permissions();
        permissions.set_readonly(false);
        fs::set_permissions(&locked, permissions).unwrap();
        let retry = clean_junks(std::mem::take(&mut cleaned.remaining));
        assert!(retry.remaining.is_empty());
        assert!(!locked.exists());
    }

    #[test]
    fn builtin_style_clean_removes_children_bottom_up_and_keeps_root() {
        let dir = TempDir::new("builtin");
        let root = &dir.0;
        fs::create_dir_all(root.join("sub").join("inner")).unwrap();
        fs::write(
            root.join("sub").join("inner").join("deep.dat"),
            vec![0u8; 7],
        )
        .unwrap();
        fs::write(root.join("sub").join("child.dat"), vec![0u8; 5]).unwrap();
        fs::write(root.join("top.dat"), vec![0u8; 3]).unwrap();

        let mut items = Vec::new();
        let mut permission_denied = 0;
        collect_tree(root, true, &[], &mut items, &mut permission_denied, &|| {
            false
        });
        assert_eq!(items.len(), 5);
        let cluster = build_cluster(JunkKind::BuiltinDir, root, items);
        assert_eq!(cluster.file_count, 5);
        assert_eq!(cluster.size, 15);

        let cleaned = clean_junks(vec![cluster]);
        assert!(cleaned.remaining.is_empty());
        let report = cleaned.report;
        assert_eq!(report.entries, 5);
        assert_eq!(report.bytes, 15);
        assert_eq!(report.failures, 0);
        assert!(root.exists());
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
    }
}
