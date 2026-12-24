//! Windows Prefetch 文件解析与目录扫描。
use crate::application::error::BackendError;
use forensic_rs::prelude::{StdVirtualFS, VirtualFileSystem};
use frnsc_prefetch::prelude::read_prefetch_file;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Clone, Debug)]
pub struct PrefetchInfo {
    pub path: PathBuf,
    pub file_name: String,
    pub executable: String,
    pub version: u32,
    pub hash: u32,
    pub run_count: u32,
    pub run_times: Vec<u64>,
    pub last_run: u64,
    pub file_size: u64,
    pub modified: u64,
}

pub fn prefetch_dir() -> PathBuf {
    crate::windows::windows_directory().join("Prefetch")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PrefetchSignature {
    dir_mtime: u64,
    file_count: u64,
    max_file_mtime: u64,
    total_file_size: u64,
}

fn prefetch_signature(dir: &Path) -> PrefetchSignature {
    let dir_mtime = fs::metadata(dir)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .map(crate::domain::time::system_time_to_filetime_ticks)
        .unwrap_or(0);
    let mut signature = PrefetchSignature {
        dir_mtime,
        file_count: 0,
        max_file_mtime: 0,
        total_file_size: 0,
    };
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pf"))
            {
                continue;
            }
            signature.file_count = signature.file_count.saturating_add(1);
            if let Ok(metadata) = entry.metadata() {
                let modified = metadata
                    .modified()
                    .ok()
                    .map(crate::domain::time::system_time_to_filetime_ticks)
                    .unwrap_or(0);
                signature.max_file_mtime = signature.max_file_mtime.max(modified);
                signature.total_file_size = signature.total_file_size.wrapping_add(metadata.len());
            }
        }
    }
    signature
}

pub fn list_prefetch() -> Result<std::sync::Arc<Vec<PrefetchInfo>>, BackendError> {
    let dir = prefetch_dir();
    let signature = prefetch_signature(&dir);
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<Option<(PrefetchSignature, std::sync::Arc<Vec<PrefetchInfo>>)>>,
    > = std::sync::OnceLock::new();
    let cached = {
        let guard = CACHE
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        guard
            .as_ref()
            .filter(|(cached, _)| {
                *cached == signature && signature.file_count > 0 && signature.dir_mtime != 0
            })
            .map(|(_, list)| std::sync::Arc::clone(list))
    };
    if let Some(list) = cached {
        return Ok(list);
    }
    let list = std::sync::Arc::new(list_prefetch_uncached(&dir)?);
    {
        let mut guard = CACHE
            .get_or_init(|| std::sync::Mutex::new(None))
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *guard = Some((signature, std::sync::Arc::clone(&list)));
    }
    Ok(list)
}

fn list_prefetch_uncached(dir: &std::path::Path) -> Result<Vec<PrefetchInfo>, BackendError> {
    let entries =
        fs::read_dir(dir).map_err(|error| BackendError::io("read prefetch directory", error))?;
    let mut list = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_prefetch = path
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pf"));
        if !is_prefetch {
            continue;
        }
        match read_prefetch(&path) {
            Ok(info) => list.push(info),
            Err(error) => log::warn!("无法解析 Prefetch 文件 {}：{error}", path.display()),
        }
    }
    list.sort_by(|left, right| right.last_run.cmp(&left.last_run));
    Ok(list)
}

pub fn read_prefetch(path: &Path) -> Result<PrefetchInfo, BackendError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_owned();
    let mut fs = StdVirtualFS::new();
    let file = fs
        .open(path)
        .map_err(|error| BackendError::other(error.to_string()))?;
    let parsed = read_prefetch_file(&file_name, file)
        .map_err(|error| BackendError::other(error.to_string()))?;
    let metadata = fs::metadata(path).map_err(|error| BackendError::io("filesystem", error))?;
    let file_size = metadata.len();
    let modified = metadata
        .modified()
        .ok()
        .map(system_time_to_ticks)
        .unwrap_or(0);
    let mut run_times: Vec<u64> = parsed
        .last_run_times
        .iter()
        .map(|time| time.filetime())
        .filter(|ticks| valid_filetime(*ticks))
        .collect();
    run_times.sort_unstable_by(|left, right| right.cmp(left));
    let last_run = run_times.first().copied().unwrap_or(0);
    let executable = if parsed.name.trim().is_empty() {
        file_name
            .strip_suffix(".pf")
            .or_else(|| file_name.strip_suffix(".PF"))
            .and_then(|stem| stem.rsplit_once('-').map(|(name, _)| name))
            .unwrap_or(&file_name)
            .to_owned()
    } else {
        parsed.name
    };
    Ok(PrefetchInfo {
        path: path.to_path_buf(),
        file_name: file_name.clone(),
        executable,
        version: parsed.version,
        hash: prefetch_hash_from_name(&file_name),
        run_count: parsed.run_count,
        run_times,
        last_run,
        file_size,
        modified,
    })
}

fn prefetch_hash_from_name(file_name: &str) -> u32 {
    let stem = file_name
        .strip_suffix(".pf")
        .or_else(|| file_name.strip_suffix(".PF"))
        .unwrap_or(file_name);
    stem.rsplit_once('-')
        .and_then(|(_, hash)| u32::from_str_radix(hash.trim(), 16).ok())
        .unwrap_or(0)
}

fn valid_filetime(ticks: u64) -> bool {
    // 2000-01-01 .. 2100-01-01 FILETIME，过滤未初始化的槽位。
    (125_911_584_000_000_000..157_469_184_000_000_000).contains(&ticks)
}

fn system_time_to_ticks(time: SystemTime) -> u64 {
    crate::domain::time::system_time_to_filetime_ticks(time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_hash_is_parsed_from_file_name() {
        assert_eq!(
            prefetch_hash_from_name("NOTEPAD.EXE-A1B2C3D4.pf"),
            0xA1B2_C3D4
        );
        assert_eq!(prefetch_hash_from_name("CMD.EXE.pf"), 0);
    }
}
