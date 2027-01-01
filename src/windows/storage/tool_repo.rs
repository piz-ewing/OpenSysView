//! Tool repository download/sync and package extraction.

use crate::application::error::{AppError, BackendError, BackgroundError};
use crate::domain::toolrepo::ToolRepo;
use crate::services::background::OneShot;
use crate::windows::system::desktop::repo_root;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const PATH_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'/')
    .remove(b'.')
    .remove(b'-')
    .remove(b'_')
    .remove(b'~')
    .remove(b':');

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ToolTaskKind {
    Repo,
    Tool(usize),
}

pub enum ToolTaskResult {
    RepoUpdated(ToolRepo),
    ToolDownloaded,
}

pub struct ActiveToolTask {
    pub kind: ToolTaskKind,
    pub progress: Arc<ToolProgress>,
    pub job: OneShot<Result<ToolTaskResult, crate::application::error::AppError>>,
}

type CancelHook = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Default)]
pub struct ToolProgress {
    total: AtomicU64,
    done: AtomicU64,
    cancel: AtomicBool,
    cancel_hook: Option<CancelHook>,
}

impl ToolProgress {
    pub fn new() -> Self {
        Self::default()
    }

    /// 直接轮询外部取消源，避免为每个下载/同步任务额外起守护线程。
    pub fn with_cancel_hook(mut self, hook: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.cancel_hook = Some(Arc::new(hook));
        self
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || self.cancel_hook.as_ref().is_some_and(|hook| hook())
    }

    fn set_total(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
    }

    fn begin_phase(&self, total: u64) {
        self.total.store(total, Ordering::Relaxed);
        self.done.store(0, Ordering::Relaxed);
    }

    fn add_done(&self, bytes: u64) {
        self.done.fetch_add(bytes, Ordering::Relaxed);
    }

    fn finish(&self) {
        let total = self.total.load(Ordering::Relaxed);
        if total > 0 {
            self.done.store(total, Ordering::Relaxed);
        }
    }

    pub fn fraction(&self) -> f32 {
        let total = self.total.load(Ordering::Relaxed);
        if total == 0 {
            return 0.0;
        }
        (self.done.load(Ordering::Relaxed) as f32 / total as f32).clamp(0.0, 1.0)
    }
}

fn http_client() -> Result<reqwest::blocking::Client, AppError> {
    crate::http_client::long_client().map_err(AppError::backend_other)
}
fn download_to_writer(
    url: &str,
    writer: &mut impl Write,
    progress: &Arc<ToolProgress>,
) -> Result<(), AppError> {
    if progress.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    let client = http_client()?;
    let mut response = client
        .get(url)
        .send()
        .map_err(|error| AppError::backend_other(format!("request failed: {error}")))?
        .error_for_status()
        .map_err(|error| AppError::backend_other(format!("request failed: {error}")))?;
    if let Some(total) = response.content_length()
        && total > 0
    {
        progress.set_total(total);
    }
    let mut chunk = vec![0u8; 64 * 1024];
    loop {
        if progress.is_cancelled() {
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        let read = response
            .read(&mut chunk)
            .map_err(|error| AppError::backend_other(format!("read response failed: {error}")))?;
        if read == 0 {
            break;
        }
        writer
            .write_all(&chunk[..read])
            .map_err(|error| AppError::io("write downloaded data", error))?;
        progress.add_done(read as u64);
    }
    writer
        .flush()
        .map_err(|error| AppError::io("flush downloaded data", error))?;
    if progress.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    progress.finish();
    Ok(())
}

fn download_to_temp(
    url: &str,
    progress: &Arc<ToolProgress>,
) -> Result<tempfile::NamedTempFile, AppError> {
    let mut temp = tempfile::NamedTempFile::new()
        .map_err(|error| AppError::io("create temporary download", error))?;
    download_to_writer(url, &mut temp, progress)?;
    Ok(temp)
}

fn copy_with_cancel(
    reader: &mut impl Read,
    writer: &mut impl Write,
    progress: &Arc<ToolProgress>,
) -> Result<(), AppError> {
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        if progress.is_cancelled() {
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        let read = reader
            .read(&mut buffer)
            .map_err(|error| AppError::io("tool repository", error))?;
        if read == 0 {
            break;
        }
        writer
            .write_all(&buffer[..read])
            .map_err(|error| AppError::io("tool repository", error))?;
    }
    writer
        .flush()
        .map_err(|error| AppError::io("tool repository", error))?;
    Ok(())
}

pub fn join_repo_url(repo_url: &str, resource: &str) -> String {
    let resource = resource.trim().trim_start_matches('/');
    if crate::windows::support::url_util::is_http_url(resource) {
        return resource.to_owned();
    }
    let encoded = utf8_percent_encode(resource, PATH_ENCODE_SET).to_string();
    crate::windows::support::url_util::join_base_resource(repo_url, &encoded)
}

fn extract_zip_to_dir<R: Read + Seek>(
    archive: R,
    dest: &Path,
    progress: &Arc<ToolProgress>,
) -> Result<(), AppError> {
    let mut zip = zip::ZipArchive::new(archive).map_err(|error| {
        AppError::Backend(BackendError::Parse(format!("invalid zip archive: {error}")))
    })?;
    let total_entries = zip.len().max(1) as u64;
    progress.begin_phase(total_entries);
    for index in 0..zip.len() {
        if progress.is_cancelled() {
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        let mut file = zip.by_index(index).map_err(|error| {
            AppError::Backend(BackendError::Parse(format!(
                "read zip entry failed: {error}"
            )))
        })?;
        let Some(name) = file.enclosed_name() else {
            progress.add_done(1);
            continue;
        };
        let out_path = dest.join(name);
        if file.is_dir() {
            std::fs::create_dir_all(&out_path)
                .map_err(|error| AppError::io("tool repository", error))?;
        } else {
            if let Some(parent) = out_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| AppError::io("tool repository", error))?;
            }
            let parent = out_path.parent().unwrap_or(dest);
            let mut temp = tempfile::NamedTempFile::new_in(parent)
                .map_err(|error| AppError::io("tool repository", error))?;
            {
                let mut writer = BufWriter::new(&mut temp);
                copy_with_cancel(&mut file, &mut writer, progress)?;
            }
            temp.persist(&out_path)
                .map_err(|error| AppError::io("tool repository", error.error))?;
        }
        progress.add_done(1);
    }
    progress.finish();
    Ok(())
}

fn remove_path(path: &Path) -> std::io::Result<()> {
    if path.is_dir() {
        std::fs::remove_dir_all(path)
    } else if path.exists() {
        std::fs::remove_file(path)
    } else {
        Ok(())
    }
}

/// 将 staging 里的顶层条目提交到 dest；任一步失败会回滚已替换的条目。
fn commit_staged_tree(
    staging: &Path,
    dest: &Path,
    progress: &Arc<ToolProgress>,
) -> Result<(), AppError> {
    std::fs::create_dir_all(dest).map_err(|error| AppError::io("tool repository", error))?;
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let backup = tempfile::Builder::new()
        .prefix(".opensysview-tool-backup-")
        .tempdir_in(parent)
        .map_err(|error| AppError::io("create tool backup directory", error))?;
    let mut installed: Vec<(std::path::PathBuf, Option<std::path::PathBuf>)> = Vec::new();
    let rollback = |installed: &mut Vec<(std::path::PathBuf, Option<std::path::PathBuf>)>| {
        for (target, previous) in installed.drain(..).rev() {
            let _ = remove_path(&target);
            if let Some(previous) = previous {
                let _ = std::fs::rename(previous, target);
            }
        }
    };
    let entries =
        std::fs::read_dir(staging).map_err(|error| AppError::io("tool repository", error))?;
    for entry in entries {
        if progress.is_cancelled() {
            rollback(&mut installed);
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                rollback(&mut installed);
                return Err(AppError::io("tool repository", error));
            }
        };
        let name = entry.file_name();
        let target = dest.join(&name);
        let previous = if target.exists() {
            let backup_path = backup.path().join(&name);
            if let Err(error) = std::fs::rename(&target, &backup_path) {
                rollback(&mut installed);
                return Err(AppError::io("tool repository", error));
            }
            Some(backup_path)
        } else {
            None
        };
        if let Err(error) = std::fs::rename(entry.path(), &target) {
            if let Some(previous) = &previous {
                let _ = std::fs::rename(previous, &target);
            }
            rollback(&mut installed);
            return Err(AppError::io("tool repository", error));
        }
        installed.push((target, previous));
    }
    Ok(())
}

fn extract_zip_reader<R: Read + Seek>(
    archive: R,
    dest: &Path,
    progress: &Arc<ToolProgress>,
) -> Result<(), AppError> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|error| AppError::io("tool repository", error))?;
    let staging = tempfile::Builder::new()
        .prefix(".opensysview-tool-staging-")
        .tempdir_in(parent)
        .map_err(|error| AppError::io("create extraction staging directory", error))?;
    extract_zip_to_dir(archive, staging.path(), progress)?;
    commit_staged_tree(staging.path(), dest, progress)
}

const TOOLREPO_MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/piz-ewing/OpenSysView/main/assets/data/toolrepo.json";

pub fn sync_tool_repo(repo_dir: &str, progress: &Arc<ToolProgress>) -> Result<ToolRepo, AppError> {
    let temp = download_to_temp(TOOLREPO_MANIFEST_URL, progress)?;
    let text = std::fs::read_to_string(temp.path())
        .map_err(|error| AppError::io("read toolrepo.json", error))?;
    let mut repo: ToolRepo = serde_json::from_str(&text).map_err(|error| {
        AppError::Backend(BackendError::Parse(format!(
            "parse toolrepo.json failed: {error}"
        )))
    })?;
    repo.reconcile();
    let root = repo_root(repo_dir);
    std::fs::create_dir_all(&root).map_err(|error| AppError::io("tool repository", error))?;
    let mut manifest_temp = tempfile::NamedTempFile::new_in(&root)
        .map_err(|error| AppError::io("tool repository", error))?;
    manifest_temp
        .write_all(text.as_bytes())
        .map_err(|error| AppError::io("tool repository", error))?;
    manifest_temp
        .flush()
        .map_err(|error| AppError::io("tool repository", error))?;
    manifest_temp
        .persist(root.join("toolrepo.json"))
        .map_err(|error| AppError::io("tool repository", error.error))?;
    Ok(repo)
}

fn validate_resource_uri(uri: &str) -> Result<(), AppError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(AppError::Backend(BackendError::invalid_request("uri")));
    }
    if crate::windows::support::url_util::is_http_url(trimmed) {
        return Err(AppError::Backend(BackendError::invalid_request("uri")));
    }
    let path = Path::new(trimmed);
    if path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        })
    {
        return Err(AppError::Backend(BackendError::invalid_request("uri")));
    }
    Ok(())
}

fn expected_sha256_for_uri(uri: &str) -> Option<String> {
    crate::domain::toolrepo::ToolRepo::embedded()
        .tools
        .iter()
        .find(|entry| entry.uri.trim().eq_ignore_ascii_case(uri.trim()))
        .map(|entry| entry.sha256.trim().to_ascii_lowercase())
        .filter(|hash| hash.len() == 64 && hash.chars().all(|ch| ch.is_ascii_hexdigit()))
}

fn sha256_file(path: &Path) -> Result<String, AppError> {
    use sha2::{Digest, Sha256};
    let mut file =
        File::open(path).map_err(|error| AppError::io("open downloaded package", error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| AppError::io("hash downloaded package", error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

pub fn download_tool_package(
    repo_url: &str,
    uri: &str,
    repo_dir: &str,
    progress: &Arc<ToolProgress>,
) -> Result<(), AppError> {
    validate_resource_uri(uri)?;
    let url = join_repo_url(repo_url, uri);
    let root = repo_root(repo_dir);
    std::fs::create_dir_all(&root).map_err(|error| AppError::io("tool repository", error))?;
    let lower = uri.to_ascii_lowercase();
    let temp = download_to_temp(&url, progress)?;
    if let Some(expected) = expected_sha256_for_uri(uri) {
        let actual = sha256_file(temp.path())?;
        if actual != expected {
            return Err(AppError::backend_other(format!(
                "tool package sha256 mismatch for {uri}: expected {expected}, got {actual}"
            )));
        }
    }
    if lower.ends_with(".zip") {
        let file = temp
            .reopen()
            .map_err(|error| AppError::io("reopen downloaded archive", error))?;
        extract_zip_reader(BufReader::new(file), &root, progress)?;
    } else {
        let relative = uri.trim().trim_start_matches(['/', '\\']);
        let out = if relative.is_empty() {
            root.join("tool_download.bin")
        } else {
            root.join(relative)
        };
        if !out.starts_with(&root) {
            return Err(AppError::Backend(BackendError::invalid_request("uri")));
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| AppError::io("tool repository", error))?;
        }
        let mut source =
            File::open(temp.path()).map_err(|error| AppError::io("tool repository", error))?;
        source
            .seek(SeekFrom::Start(0))
            .map_err(|error| AppError::io("tool repository", error))?;
        let parent = out.parent().unwrap_or(&root);
        let mut temp = tempfile::NamedTempFile::new_in(parent)
            .map_err(|error| AppError::io("tool repository", error))?;
        {
            let mut writer = BufWriter::new(&mut temp);
            copy_with_cancel(&mut source, &mut writer, progress)?;
        }
        temp.persist(&out)
            .map_err(|error| AppError::io("tool repository", error.error))?;
        progress.finish();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn extracts_zip_entries_atomically() {
        let dir = tempfile::tempdir().expect("temp dir");
        let existing = dir.path().join("a");
        std::fs::create_dir_all(&existing).expect("create dir");
        std::fs::write(existing.join("b.txt"), b"old").expect("write old file");

        let mut archive = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut archive);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("a/b.txt", options).expect("start file");
            writer.write_all(b"hello").expect("write zip entry");
            writer.finish().expect("finish zip");
        }
        archive.set_position(0);
        let progress = Arc::new(ToolProgress::new());
        extract_zip_reader(archive, dir.path(), &progress).expect("extract");
        assert_eq!(
            std::fs::read(existing.join("b.txt")).expect("read extracted"),
            b"hello"
        );
    }

    #[test]
    fn sha256_file_hashes_downloaded_bytes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("payload.bin");
        std::fs::write(&path, b"abc").expect("write");
        assert_eq!(
            sha256_file(&path).expect("hash"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn resource_uri_rejects_absolute_urls_and_traversal() {
        assert!(validate_resource_uri("https://example.com/a.zip").is_err());
        assert!(validate_resource_uri("..\\escape.bin").is_err());
        assert!(validate_resource_uri("sub/../../escape.bin").is_err());
        assert!(validate_resource_uri("C:\\Windows\\tmp.bin").is_err());
        assert!(validate_resource_uri("").is_err());
        assert!(validate_resource_uri("upx-win64.zip").is_ok());
        assert!(validate_resource_uri("nested/tool.bin").is_ok());
    }

    #[test]
    fn cancelled_extract_leaves_existing_files_untouched() {
        let dir = tempfile::tempdir().expect("temp dir");
        let existing = dir.path().join("a");
        std::fs::create_dir_all(&existing).expect("create dir");
        std::fs::write(existing.join("b.txt"), b"old").expect("write old file");

        let mut archive = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut archive);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("a/b.txt", options).expect("start file");
            writer.write_all(b"new").expect("write zip entry");
            writer.finish().expect("finish zip");
        }
        archive.set_position(0);
        let progress = Arc::new(ToolProgress::new());
        progress.cancel();
        assert!(matches!(
            extract_zip_reader(archive, dir.path(), &progress),
            Err(AppError::Background(BackgroundError::Cancelled))
        ));
        assert_eq!(
            std::fs::read(existing.join("b.txt")).expect("read existing"),
            b"old"
        );
    }
}
