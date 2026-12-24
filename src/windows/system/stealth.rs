//! 隐身模式：从 %TEMP% 下的随机副本运行时启用，随机化窗口标题并禁止再次切换。

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
};

use crate::application::error::{AppError, BackgroundError};
use crate::services::background::CancelToken;

pub const HIDDEN_INSTANCE_MARKER: &str = "--hidden-instance";
const HIDDEN_COPY_MANIFEST: &str = ".session-copy-index";

static HIDDEN_MODE: AtomicBool = AtomicBool::new(false);
static HIDDEN_TITLE: OnceLock<String> = OnceLock::new();

fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0u8; len];
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(format!("BCryptGenRandom failed: NTSTATUS 0x{status:08X}"));
    }
    Ok(bytes)
}

fn random_hex(bytes: usize) -> Result<String, String> {
    Ok(hex::encode(random_bytes(bytes)?))
}

fn random_label(len: usize) -> Result<String, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    const LIMIT: usize = 256 - (256 % ALPHABET.len());
    let mut output = String::with_capacity(len);
    while output.len() < len {
        let remaining = len - output.len();
        let bytes = random_bytes(remaining.saturating_mul(2).max(16))?;
        for byte in bytes {
            let index = usize::from(byte);
            if index < LIMIT {
                output.push(ALPHABET[index % ALPHABET.len()] as char);
                if output.len() == len {
                    break;
                }
            }
        }
    }
    Ok(output)
}

fn normalize_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

/// 判断路径是否位于指定目录之下（Windows 路径大小写不敏感，目录边界按反斜杠判断）。
pub(crate) fn path_is_under_directory(path: &Path, directory: &Path) -> bool {
    let directory = normalize_path(directory);
    if directory.is_empty() {
        return false;
    }
    let file = normalize_path(path);
    file.len() > directory.len()
        && file.starts_with(&directory)
        && file.as_bytes().get(directory.len()) == Some(&b'\\')
}

/// 判断当前进程是否从 %TEMP%（含子目录）运行。
pub fn is_running_from_temp() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe = fs::canonicalize(&exe).unwrap_or(exe);
    let temp = std::env::temp_dir();
    let temp = fs::canonicalize(&temp).unwrap_or(temp);
    path_is_under_directory(&exe, &temp)
}

/// 在进程启动早期调用：检测隐身模式并生成一次性随机标题。
pub fn initialize() -> bool {
    let current_exe = std::env::current_exe().ok();
    let hidden = is_running_from_temp();
    HIDDEN_MODE.store(hidden, Ordering::Release);
    cleanup_stale_hidden_copies(current_exe.as_deref());
    if hidden {
        let title = random_label(12).unwrap_or_else(|error| {
            log::error!("Failed to generate hidden mode title: {error}");
            "Application".to_owned()
        });
        let _ = HIDDEN_TITLE.set(title);
    }
    hidden
}

pub fn hidden_mode() -> bool {
    HIDDEN_MODE.load(Ordering::Acquire)
}

pub fn hidden_title() -> Option<&'static str> {
    HIDDEN_TITLE.get().map(String::as_str)
}

fn is_hidden_copy_name(name: &str) -> bool {
    let stem = name
        .strip_suffix(".exe")
        .or_else(|| name.strip_suffix(".EXE"));
    stem.is_some_and(|stem| stem.len() == 16 && stem.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

fn is_hidden_copy_in_temp(path: &Path, temp_dir: &Path) -> bool {
    path.parent() == Some(temp_dir)
        && path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(is_hidden_copy_name)
}

fn hidden_manifest_path(temp_dir: &Path) -> PathBuf {
    temp_dir.join(HIDDEN_COPY_MANIFEST)
}

fn is_recently_modified(path: &Path) -> bool {
    fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
        .is_some_and(|modified| {
            SystemTime::now()
                .duration_since(modified)
                .is_ok_and(|age| age < Duration::from_secs(60))
        })
}

fn cleanup_stale_copies_in(temp_dir: &Path, current_exe: Option<&Path>) {
    let manifest = hidden_manifest_path(temp_dir);
    let Ok(contents) = fs::read_to_string(&manifest) else {
        return;
    };
    let current = current_exe
        .map(|path| normalize_path(&fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())));
    let mut kept = Vec::new();
    for line in contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let path = PathBuf::from(line);
        if !is_hidden_copy_in_temp(&path, temp_dir) {
            continue;
        }
        let is_current = current.as_ref().is_some_and(|current| {
            let path_normalized =
                normalize_path(&fs::canonicalize(&path).unwrap_or_else(|_| path.clone()));
            &path_normalized == current
        });
        if is_current || is_recently_modified(&path) {
            kept.push(line.to_owned());
            continue;
        }
        match fs::remove_file(&path) {
            Ok(()) => log::debug!("Removed stale hidden mode copy"),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                log::debug!("Unable to remove stale hidden mode copy: {error}");
                kept.push(line.to_owned());
            }
        }
    }
    if kept.is_empty() {
        let _ = fs::remove_file(&manifest);
    } else {
        let _ = crate::services::atomic_file::atomic_write(
            &manifest,
            (kept.join("\n") + "\n").as_bytes(),
        );
    }
}

fn cleanup_stale_hidden_copies(current_exe: Option<&Path>) {
    let temp_dir = std::env::temp_dir();
    cleanup_stale_copies_in(&temp_dir, current_exe);
}

fn record_hidden_copy(path: &Path) {
    let temp_dir = std::env::temp_dir();
    let manifest = hidden_manifest_path(&temp_dir);
    let line = path.to_string_lossy().into_owned();
    let mut contents = match fs::read_to_string(&manifest) {
        Ok(contents) => contents,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => {
            log::warn!("Failed to read hidden mode copy index: {error}");
            String::new()
        }
    };
    if contents.lines().any(|entry| entry.trim() == line) {
        return;
    }
    if !contents.is_empty() && !contents.ends_with('\n') {
        contents.push('\n');
    }
    contents.push_str(&line);
    contents.push('\n');
    if let Err(error) = crate::services::atomic_file::atomic_write(&manifest, contents.as_bytes()) {
        log::warn!("Failed to record hidden mode copy: {error}");
    }
}

fn copy_self_to_temp(cancel: &CancelToken) -> Result<PathBuf, AppError> {
    let source_path = std::env::current_exe()
        .map_err(|error| AppError::io("resolve current executable", error))?;
    let temp_dir = std::env::temp_dir();
    let mut source =
        File::open(&source_path).map_err(|error| AppError::io("open current executable", error))?;
    for _ in 0..8 {
        if cancel.is_cancelled() {
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        let name = random_hex(8).map_err(AppError::backend_other)?;
        let destination = temp_dir.join(format!("{name}.exe"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&destination)
        {
            Ok(mut output) => {
                // 创建后立即登记，异常退出时启动清理仍能找到半成品副本。
                record_hidden_copy(&destination);
                let copied = (|| -> Result<(), AppError> {
                    let mut buffer = [0u8; 1024 * 1024];
                    loop {
                        if cancel.is_cancelled() {
                            return Err(AppError::Background(BackgroundError::Cancelled));
                        }
                        let read = source
                            .read(&mut buffer)
                            .map_err(|error| AppError::io("read current executable", error))?;
                        if read == 0 {
                            break;
                        }
                        output
                            .write_all(&buffer[..read])
                            .map_err(|error| AppError::io("copy executable to temp", error))?;
                    }
                    output
                        .sync_all()
                        .map_err(|error| AppError::io("sync temp executable", error))
                })();
                if let Err(error) = copied {
                    let _ = fs::remove_file(&destination);
                    return Err(error);
                }
                return Ok(destination);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(AppError::io("create temp executable", error)),
        }
    }
    Err(AppError::backend_other(
        "failed to allocate a unique temporary executable name",
    ))
}

/// 将当前可执行文件复制到 %TEMP% 下并启动随机副本；调用方随后应退出当前实例。
pub fn launch_hidden_instance(cancel: &CancelToken) -> Result<PathBuf, AppError> {
    if is_running_from_temp() {
        return Err(AppError::backend_other("already running in hidden mode"));
    }
    let destination = copy_self_to_temp(cancel)?;
    if cancel.is_cancelled() {
        let _ = fs::remove_file(&destination);
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    let destination_text = destination.to_string_lossy().into_owned();
    if let Err(error) =
        super::desktop::spawn_process(&destination_text, HIDDEN_INSTANCE_MARKER, None, false)
    {
        let _ = fs::remove_file(&destination);
        return Err(AppError::Backend(error));
    }
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn temp_path_check_respects_directory_boundary_and_case() {
        assert!(path_is_under_directory(
            Path::new(r"C:\Users\Example\AppData\Local\Temp\abc123.exe"),
            Path::new(r"C:\Users\Example\AppData\Local\Temp")
        ));
        assert!(path_is_under_directory(
            Path::new(r"c:\users\example\appdata\local\temp\sub\ABC.EXE"),
            Path::new(r"C:\Users\Example\AppData\Local\Temp\")
        ));
        assert!(!path_is_under_directory(
            Path::new(r"C:\Users\Example\AppData\Local\Temp2\abc.exe"),
            Path::new(r"C:\Users\Example\AppData\Local\Temp")
        ));
    }

    #[test]
    fn random_names_have_expected_shape() {
        let name = random_hex(8).expect("random hex");
        assert_eq!(name.len(), 16);
        assert!(name.chars().all(|ch| ch.is_ascii_hexdigit()));
        let label = random_label(12).expect("random label");
        assert_eq!(label.chars().count(), 12);
        assert!(label.chars().all(|ch| ch.is_ascii_alphanumeric()));
    }
    #[test]
    fn hidden_copy_names_are_strict() {
        assert!(is_hidden_copy_name("0123456789abcdef.exe"));
        assert!(!is_hidden_copy_name("0123456789abcdef.tmp"));
        assert!(!is_hidden_copy_name("0123456789abcde.exe"));
        assert!(!is_hidden_copy_name("xyz123456789abcd.exe"));
    }

    #[test]
    fn cleanup_removes_stale_hidden_copies_and_keeps_current() {
        let dir = tempfile::tempdir().expect("tempdir");
        let current = dir.path().join("1111111111111111.exe");
        let stale = dir.path().join("2222222222222222.exe");
        let foreign = dir.path().join("keep-me.txt");
        fs::write(&current, b"current").expect("current");
        fs::write(&stale, b"stale").expect("stale");
        fs::write(&foreign, b"foreign").expect("foreign");
        File::options()
            .write(true)
            .open(&stale)
            .expect("open stale")
            .set_modified(SystemTime::now() - Duration::from_secs(120))
            .expect("set stale mtime");
        let manifest = hidden_manifest_path(dir.path());
        fs::write(
            &manifest,
            format!(
                "{}\n{}\n{}\n",
                current.display(),
                stale.display(),
                foreign.display()
            ),
        )
        .expect("manifest");
        cleanup_stale_copies_in(dir.path(), Some(&current));
        assert!(current.exists());
        assert!(!stale.exists());
        assert!(foreign.exists());
        let remaining = fs::read_to_string(&manifest).expect("manifest remains");
        assert!(remaining.contains("1111111111111111.exe"));
        assert!(!remaining.contains("2222222222222222.exe"));
        assert!(!remaining.contains("keep-me.txt"));
    }
}
