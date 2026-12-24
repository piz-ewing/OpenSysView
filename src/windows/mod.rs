pub mod kernel;
pub mod memory;
pub mod network;
pub mod process;
pub mod security;
pub mod storage;
pub mod support;
pub mod system;

use std::ffi::OsStr;
use std::io;
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, HANDLE, INVALID_HANDLE_VALUE, SYSTEMTIME},
    Storage::FileSystem::FileTimeToLocalFileTime,
    System::Time::FileTimeToSystemTime,
};

pub struct Handle(pub HANDLE);

// Win32 HANDLE 只是内核对象引用；Handle 拥有唯一的关闭责任，底层读写 API 可跨线程使用。
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Handle {
    pub fn new(raw: HANDLE) -> io::Result<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// 解析 Windows 安装目录（SystemRoot），避免硬编码 `C:\Windows`。
pub fn windows_directory() -> std::path::PathBuf {
    use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;
    let mut buffer = vec![0u16; 1024];
    let len = unsafe { GetWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
    if len > 0 && (len as usize) < buffer.len() {
        let directory = decode_wide_units(&buffer[..len as usize]);
        if !directory.trim().is_empty() {
            return std::path::PathBuf::from(directory);
        }
    }
    std::env::var_os("SystemRoot")
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"))
}

/// Expands Windows `%VAR%` placeholders using the current process environment.
pub fn expand_windows_env(input: &str) -> String {
    use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
    if input.is_empty() {
        return String::new();
    }
    let source = wide(input);
    unsafe {
        let needed = ExpandEnvironmentStringsW(source.as_ptr(), std::ptr::null_mut(), 0);
        if needed == 0 {
            return input.to_owned();
        }
        let mut buffer = vec![0u16; needed as usize];
        let written = ExpandEnvironmentStringsW(source.as_ptr(), buffer.as_mut_ptr(), needed);
        if written == 0 || written > needed {
            return input.to_owned();
        }
        let len = (written as usize).saturating_sub(1);
        String::from_utf16_lossy(&buffer[..len])
    }
}

pub fn command_line_executable(command: &str) -> String {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let expanded = expand_windows_env(trimmed);
    let expanded = expanded.trim();
    if let Some(rest) = expanded.strip_prefix('"') {
        if let Some(end) = rest.find('"') {
            return rest[..end].to_owned();
        }
        return rest.to_owned();
    }
    let lower = expanded.to_ascii_lowercase();
    if let Some(index) = lower.find(".exe") {
        return expanded[..index + 4].to_owned();
    }
    expanded
        .split_whitespace()
        .next()
        .unwrap_or(expanded)
        .to_owned()
}

/// Resolves a command line executable to an existing absolute path when possible.
/// Handles quoted paths, `%VAR%`, `\SystemRoot\`, `\??\` prefixes and bare names in System32/PATH.
pub fn resolve_executable_path(command: &str) -> String {
    use std::path::{Path, PathBuf};
    let mut exe = command_line_executable(command);
    if exe.is_empty() {
        return exe;
    }
    if let Some(rest) = exe.strip_prefix(r"\??\") {
        exe = rest.to_owned();
    } else if let Some(rest) = exe.strip_prefix(r"\\?\") {
        exe = rest.to_owned();
    }
    if exe.to_ascii_lowercase().starts_with(r"\systemroot\") {
        if let Ok(root) = std::env::var("SystemRoot") {
            exe = format!("{}\\{}", root.trim_end_matches('\\'), &exe[1..]);
        }
    }
    let exe = expand_windows_env(&exe);
    let exe = exe.trim().trim_matches('"').to_owned();
    if exe.is_empty() {
        return exe;
    }
    if Path::new(&exe).is_file() {
        return exe;
    }
    if exe.contains('\\') || exe.contains('/') || exe.contains(':') {
        return exe;
    }
    if let Ok(root) = std::env::var("SystemRoot") {
        for sub in ["System32", "SysWOW64", ""] {
            let candidate = if sub.is_empty() {
                PathBuf::from(&root).join(&exe)
            } else {
                PathBuf::from(&root).join(sub).join(&exe)
            };
            if candidate.is_file() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(';') {
            let dir = dir.trim().trim_matches('"');
            if dir.is_empty() {
                continue;
            }
            let candidate = PathBuf::from(dir).join(&exe);
            if candidate.is_file() {
                return candidate.to_string_lossy().into_owned();
            }
        }
    }
    exe
}

pub fn is_microsoft_company(company: &str) -> bool {
    company.to_ascii_lowercase().contains("microsoft")
}

pub fn wide(value: impl AsRef<OsStr>) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    value.as_ref().encode_wide().chain(Some(0)).collect()
}

/// 解码以 NUL 结尾或不含 NUL 的 UTF-16 单元序列。
pub(crate) fn decode_wide_units(units: &[u16]) -> String {
    let len = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16_lossy(&units[..len])
}

pub fn filetime_ticks(value: FILETIME) -> u64 {
    ((value.dwHighDateTime as u64) << 32) | value.dwLowDateTime as u64
}

/// 把 FILETIME 格式化为本地时间 `yyyy/mm/dd hh:mm:ss`。
pub fn format_local_filetime(ticks: u64) -> String {
    unsafe {
        let file_time = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let mut local = FILETIME::default();
        if FileTimeToLocalFileTime(&file_time, &mut local) == 0 {
            return "-".into();
        }
        let mut time = SYSTEMTIME::default();
        if FileTimeToSystemTime(&local, &mut time) == 0 {
            return "-".into();
        }
        format!(
            "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
            time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
        )
    }
}

/// 本地时间 `yyyy-mm-dd hh:mm:ss`（报告/表格展示用）。
pub fn format_local_filetime_dash(ticks: u64) -> String {
    format_local_filetime(ticks).replace('/', "-")
}

pub fn format_filetime(ticks: u64) -> String {
    use windows_sys::Win32::{
        Foundation::{FILETIME, SYSTEMTIME},
        System::Time::FileTimeToSystemTime,
    };
    let time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let mut output = SYSTEMTIME::default();
    if unsafe { FileTimeToSystemTime(&time, &mut output) } == 0 {
        return "-".into();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        output.wYear, output.wMonth, output.wDay, output.wHour, output.wMinute, output.wSecond
    )
}
