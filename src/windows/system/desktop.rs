//! Windows 桌面相关能力：管理员检测、权限切换重启、运行对话框、工具启动。
use super::super::{Handle, expand_windows_env, wide};
use crate::application::error::BackendError;
use core::ffi::c_void;
use cpui::t;
use std::env;
use std::ffi::OsStr;
use std::io;
use std::iter::repeat_n;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::{
    Foundation::*,
    Security::*,
    Storage::FileSystem::SYNCHRONIZE,
    System::{
        DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
        Environment::*,
        Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
        Shutdown::{
            EWX_FORCE, EWX_LOGOFF, EWX_POWEROFF, EWX_REBOOT, ExitWindowsEx, LockWorkStation,
        },
        Threading::*,
    },
    UI::{Shell::*, WindowsAndMessaging::*},
};

const CF_UNICODETEXT: u32 = 13;

#[link(name = "dnsapi")]
unsafe extern "system" {
    fn DnsFlushResolverCache() -> windows_sys::core::BOOL;
}

pub(crate) fn ensure_com() {
    crate::windows::support::com::ensure_sta();
}

pub fn elevated() -> io::Result<bool> {
    unsafe {
        let mut raw = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle::new(raw)?;
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0;
        if GetTokenInformation(
            token.0,
            TokenElevation,
            &mut elevation as *mut _ as _,
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(elevation.TokenIsElevated != 0)
    }
}

/// 调出 Windows 自带的“运行”对话框（实现位于 compat 隔离层）。
pub fn run_dialog() -> io::Result<()> {
    crate::windows::support::compat::undocumented_shell::run_dialog()
}

/// 显示原生提示框（用于没有主窗口的命令行动作）。
pub fn show_message_box(title: &str, text: &str) {
    show_message_box_with_icon(title, text, MB_ICONINFORMATION);
}

/// 显示原生错误提示框（用于没有主窗口的命令行动作）。
pub fn show_error_message_box(title: &str, text: &str) {
    show_message_box_with_icon(title, text, MB_ICONERROR);
}

fn show_message_box_with_icon(title: &str, text: &str, icon: u32) {
    let title = wide(title);
    let text = wide(text);
    unsafe {
        MessageBoxW(ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | icon);
    }
}

pub struct Restart {
    process: Handle,
    started: Instant,
    target_admin: bool,
}

pub(crate) fn enable_privilege(name: &str) -> io::Result<()> {
    unsafe {
        let mut raw = ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut raw,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let token = Handle::new(raw)?;
        let mut luid = LUID::default();
        let name = wide(name);
        if LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid) == 0 {
            return Err(io::Error::last_os_error());
        }
        let privileges = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES {
                Luid: luid,
                Attributes: SE_PRIVILEGE_ENABLED,
            }],
        };
        SetLastError(ERROR_SUCCESS);
        if AdjustTokenPrivileges(token.0, 0, &privileges, 0, ptr::null_mut(), ptr::null_mut()) == 0
        {
            return Err(io::Error::last_os_error());
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_NOT_ALL_ASSIGNED as i32) {
            return Err(error);
        }
        Ok(())
    }
}

fn enable_launch_privileges() -> Vec<String> {
    let mut failures = Vec::new();
    for name in [
        "SeImpersonatePrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeIncreaseQuotaPrivilege",
    ] {
        if let Err(error) = enable_privilege(name) {
            log::warn!("Could not enable: {error}");
            failures.push(format!("{name}: {error}"));
        }
    }
    failures
}

fn duplicate_primary_token(source: &Handle) -> io::Result<Handle> {
    unsafe {
        let mut raw = ptr::null_mut();
        if DuplicateTokenEx(
            source.0,
            TOKEN_QUERY
                | TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            ptr::null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut raw,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Handle::new(raw)
    }
}

fn launch_with_ordinary_token(source: &Handle, exe: &Path, params: &str) -> io::Result<Handle> {
    launch_with_token(source, exe, params, true)
}

fn launch_with_token(
    source: &Handle,
    exe: &Path,
    params: &str,
    require_ordinary: bool,
) -> io::Result<Handle> {
    unsafe {
        let token = duplicate_primary_token(source)?;
        if require_ordinary {
            let mut elevation = TOKEN_ELEVATION::default();
            let mut returned = 0;
            if GetTokenInformation(
                token.0,
                TokenElevation,
                &mut elevation as *mut _ as _,
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            if elevation.TokenIsElevated != 0 {
                return Err(io::Error::other("Candidate token is elevated"));
            }
        }
        let mut environment = ptr::null_mut();
        if CreateEnvironmentBlock(&mut environment, token.0, 0) == 0 {
            return Err(io::Error::last_os_error());
        }
        let exe_wide = wide(exe);
        let command_line = if params.is_empty() {
            quote(exe.as_os_str())
        } else {
            format!("{} {params}", quote(exe.as_os_str()))
        };
        let mut errors = Vec::new();
        let mut info = PROCESS_INFORMATION::default();
        let mut created = false;
        for flags in [0, LOGON_WITH_PROFILE] {
            let startup = STARTUPINFOW {
                cb: size_of::<STARTUPINFOW>() as u32,
                ..Default::default()
            };
            let mut command = wide(&command_line);
            if CreateProcessWithTokenW(
                token.0,
                flags,
                exe_wide.as_ptr(),
                command.as_mut_ptr(),
                CREATE_UNICODE_ENVIRONMENT,
                environment,
                ptr::null(),
                &startup,
                &mut info,
            ) != 0
            {
                created = true;
                break;
            }
            errors.push(format!(
                "CreateProcessWithTokenW(logon_flags={flags}) failed: {}",
                io::Error::last_os_error()
            ));
            info = PROCESS_INFORMATION::default();
        }
        if !created {
            let startup = STARTUPINFOW {
                cb: size_of::<STARTUPINFOW>() as u32,
                ..Default::default()
            };
            let mut command = wide(&command_line);
            if CreateProcessAsUserW(
                token.0,
                exe_wide.as_ptr(),
                command.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_UNICODE_ENVIRONMENT,
                environment,
                ptr::null(),
                &startup,
                &mut info,
            ) != 0
            {
                created = true;
            } else {
                errors.push(format!(
                    "CreateProcessAsUserW failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        DestroyEnvironmentBlock(environment);
        if !created {
            return Err(io::Error::other(errors.join("; ")));
        }
        let _thread = Handle::new(info.hThread)?;
        Handle::new(info.hProcess)
    }
}

/// 使用目标进程的令牌启动一个 cmd.exe。
pub fn run_as_user(pid: u32) -> io::Result<()> {
    enable_launch_privileges();
    let exe = env::var_os("ComSpec")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("C:\\Windows\\System32\\cmd.exe"));
    unsafe {
        let process = Handle::new(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid))?;
        let mut raw = ptr::null_mut();
        if OpenProcessToken(process.0, TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Handle::new(raw)?;
        launch_with_token(&token, &exe, "", false)?;
    }
    Ok(())
}

/// 当前进程的 linked token。只有持有 SeTcbPrivilege 时它才是可用的
/// primary token；普通提权管理员拿到的往往只是 identification 级令牌。
fn linked_ordinary_token() -> io::Result<Handle> {
    unsafe {
        let mut raw = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        let current = Handle::new(raw)?;
        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut returned = 0;
        if GetTokenInformation(
            current.0,
            TokenLinkedToken,
            &mut linked as *mut _ as _,
            size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut returned,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        Handle::new(linked.LinkedToken)
    }
}

fn interactive_shell_token() -> io::Result<Handle> {
    unsafe {
        let shell = GetShellWindow();
        if shell.is_null() {
            return Err(io::Error::other(
                "The interactive Windows shell is unavailable",
            ));
        }
        let mut pid = 0;
        GetWindowThreadProcessId(shell, &mut pid);
        let process = Handle::new(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid))?;
        let mut raw = ptr::null_mut();
        if OpenProcessToken(process.0, TOKEN_QUERY | TOKEN_DUPLICATE, &mut raw) == 0 {
            return Err(io::Error::last_os_error());
        }
        Handle::new(raw)
    }
}

/// 重启替换进程时附加的参数，用于跳过单实例检查。
pub const RESTART_MARKER: &str = "--replace";
/// 管理员/普通模式切换重启时携带上次所在功能页面的参数前缀。
pub const NAV_ARG_PREFIX: &str = "--nav=";
/// 提权重启后自动进入内核模式的参数前缀；值为 `defaults` 或 `configured`。
pub const KERNEL_MODE_ARG_PREFIX: &str = "--kernel-mode=";

/// 从启动参数恢复“提权重启后自动进入内核模式”的意图，返回是否使用默认驱动配置。
pub fn parse_kernel_mode_restart_arg(args: &[String]) -> Option<bool> {
    args.iter().find_map(|arg| {
        let value = arg.strip_prefix(KERNEL_MODE_ARG_PREFIX)?;
        match value {
            "defaults" => Some(true),
            "configured" => Some(false),
            _ => None,
        }
    })
}

fn restart_args(
    raw_args: impl IntoIterator<Item = std::ffi::OsString>,
    navigation: Option<&str>,
    enter_kernel_mode: Option<bool>,
) -> Vec<String> {
    let mut raw_args: Vec<std::ffi::OsString> = raw_args.into_iter().collect();
    raw_args.retain(|arg| {
        let text = arg.to_string_lossy();
        text != RESTART_MARKER
            && !text.starts_with(NAV_ARG_PREFIX)
            && !text.starts_with(KERNEL_MODE_ARG_PREFIX)
    });
    let mut args: Vec<String> = raw_args.iter().map(|arg| quote(arg)).collect();
    if let Some(navigation) = navigation {
        let nav_arg = format!("{NAV_ARG_PREFIX}{navigation}");
        args.push(quote(std::ffi::OsStr::new(&nav_arg)));
    }
    if let Some(use_defaults) = enter_kernel_mode {
        let value = if use_defaults {
            "defaults"
        } else {
            "configured"
        };
        args.push(format!("{KERNEL_MODE_ARG_PREFIX}{value}"));
    }
    args.push(RESTART_MARKER.to_owned());
    args
}

impl Restart {
    pub fn start(as_admin: bool) -> io::Result<Self> {
        Self::start_with_args(as_admin, None)
    }

    pub fn start_with_args(as_admin: bool, navigation: Option<&str>) -> io::Result<Self> {
        Self::start_with_options(as_admin, navigation, None)
    }

    pub fn start_with_options(
        as_admin: bool,
        navigation: Option<&str>,
        enter_kernel_mode: Option<bool>,
    ) -> io::Result<Self> {
        let exe = env::current_exe()?;
        let params = restart_args(env::args_os().skip(1), navigation, enter_kernel_mode).join(" ");
        let process = unsafe {
            if as_admin {
                let exe_wide = wide(&exe);
                let params_wide = wide(&params);
                let verb = wide("runas");
                let mut info = SHELLEXECUTEINFOW {
                    cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
                    fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
                    lpVerb: verb.as_ptr(),
                    lpFile: exe_wide.as_ptr(),
                    lpParameters: params_wide.as_ptr(),
                    nShow: SW_SHOWNORMAL,
                    ..Default::default()
                };
                if ShellExecuteExW(&mut info) == 0 {
                    return Err(io::Error::last_os_error());
                }
                Handle::new(info.hProcess)?
            } else {
                let privilege_failures = enable_launch_privileges();
                let mut errors = Vec::new();
                // The interactive shell token is a real primary medium-integrity
                // token. TokenLinkedToken from an elevated process is only an
                // identification-level impersonation token unless the caller
                // holds SeTcbPrivilege, so it cannot launch a process.
                let result = interactive_shell_token()
                    .and_then(|shell| launch_with_ordinary_token(&shell, &exe, &params));
                match result {
                    Ok(process) => process,
                    Err(shell_error) => {
                        errors.push(format!("desktop shell token: {shell_error}"));
                        match linked_ordinary_token()
                            .and_then(|token| launch_with_ordinary_token(&token, &exe, &params))
                        {
                            Ok(process) => process,
                            Err(linked_error) => {
                                errors.push(format!("linked token: {linked_error}"));
                                if !privilege_failures.is_empty() {
                                    errors.push(format!(
                                        "privileges: {}",
                                        privilege_failures.join(", ")
                                    ));
                                }
                                return Err(io::Error::other(errors.join("; ")));
                            }
                        }
                    }
                }
            }
        };
        Ok(Self {
            process,
            started: Instant::now(),
            target_admin: as_admin,
        })
    }

    /// 等待新实例出现可见窗口并确认其权限级别。
    pub fn ready(&self) -> io::Result<bool> {
        unsafe extern "system" fn find(hwnd: HWND, data: LPARAM) -> windows_sys::core::BOOL {
            let state = unsafe { &mut *(data as *mut (u32, bool, bool, bool)) };
            let mut pid = 0;
            unsafe {
                GetWindowThreadProcessId(hwnd, &mut pid);
            }
            // 替换进程由我们直接启动且拥有独立 PID；主窗口是它启动后创建的顶层可见窗口。
            // 不再要求固定标题前缀：隐身模式标题随机化，普通模式标题也可能随语言/配置变化。
            if pid == state.0 && unsafe { IsWindowVisible(hwnd) } != 0 {
                let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if process.is_null() {
                    return 1;
                }
                let process = Handle(process);
                let mut token = ptr::null_mut();
                let opened = unsafe { OpenProcessToken(process.0, TOKEN_QUERY, &mut token) };
                if opened == 0 {
                    return 1;
                }
                let token = Handle(token);
                let mut elevation = TOKEN_ELEVATION::default();
                let mut returned = 0;
                let queried = unsafe {
                    GetTokenInformation(
                        token.0,
                        TokenElevation,
                        &mut elevation as *mut _ as _,
                        size_of::<TOKEN_ELEVATION>() as u32,
                        &mut returned,
                    )
                };
                if queried == 0 || (elevation.TokenIsElevated != 0) != state.1 {
                    state.3 = true;
                    return 0;
                }
                state.2 = true;
                return 0;
            }
            1
        }
        unsafe {
            if WaitForSingleObject(self.process.0, 0) != WAIT_TIMEOUT {
                return Err(io::Error::other(
                    "The replacement app exited before opening its window",
                ));
            }
            let mut state = (
                GetProcessId(self.process.0),
                self.target_admin,
                false,
                false,
            );
            EnumWindows(Some(find), &mut state as *mut _ as _);
            if state.3 {
                return Err(io::Error::other(
                    "Replacement app started with the wrong privilege level",
                ));
            }
            if state.2 {
                return Ok(true);
            }
        }
        if self.started.elapsed() > Duration::from_secs(30) {
            Err(io::Error::other(
                "Timed out waiting for the replacement app",
            ))
        } else {
            Ok(false)
        }
    }
}

pub fn quote(value: &OsStr) -> String {
    let mut result = String::from("\"");
    let mut slashes = 0;
    for ch in value.to_string_lossy().chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        if ch == '"' {
            result.extend(repeat_n('\\', slashes * 2 + 1));
        } else {
            result.extend(repeat_n('\\', slashes));
        }
        result.push(ch);
        slashes = 0;
    }
    result.extend(repeat_n('\\', slashes * 2));
    result.push('"');
    result
}

fn shell_execute(
    program: &str,
    params: Option<&str>,
    directory: Option<&Path>,
) -> Result<(), BackendError> {
    let verb = wide("open");
    let file = wide(program);
    let params = params.map(wide);
    let dir = directory.map(wide);
    let result = unsafe {
        ShellExecuteW(
            ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params
                .as_ref()
                .map(|value| value.as_ptr())
                .unwrap_or(ptr::null()),
            dir.as_ref()
                .map(|value| value.as_ptr())
                .unwrap_or(ptr::null()),
            SW_SHOWNORMAL,
        )
    };
    if result as isize > 32 {
        Ok(())
    } else {
        Err(BackendError::other(format!(
            "{}: {}",
            t!("shellexecutew_failed").to_string(),
            result as isize
        )))
    }
}

pub fn open_url(url: &str) -> Result<(), BackendError> {
    if url.trim().is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    shell_execute(url.trim(), None, None)
}

pub fn open_folder(path: &str) -> Result<(), BackendError> {
    shell_execute("explorer.exe", Some(&format!("\"{path}\"")), None)
}

pub fn open_file(path: &str) -> Result<(), BackendError> {
    if path.trim().is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    shell_execute(path, None, None)
}

pub fn show_in_explorer(path: &str) -> Result<(), BackendError> {
    if path.trim().is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    shell_execute("explorer.exe", Some(&format!("/select,\"{path}\"")), None)
}

/// Opens the Windows shell file properties dialog for `path`.
pub fn show_file_properties(path: &str) -> Result<(), BackendError> {
    if path.trim().is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    let verb = wide("properties");
    let file = wide(path);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_INVOKEIDLIST,
        hwnd: ptr::null_mut(),
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: ptr::null(),
        lpDirectory: ptr::null(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(())
    }
}

pub fn open_system_console(console: &str) -> Result<(), BackendError> {
    shell_execute(console, None, None)
}

pub fn open_registry_editor() -> Result<(), BackendError> {
    shell_execute("regedit.exe", None, None)
}

pub fn edit_text_file(path: &str) -> Result<(), BackendError> {
    shell_execute("notepad.exe", Some(&format!("\"{path}\"")), None)
}

/// `CF_UNICODETEXT` 以 NUL 结尾；文本中第一个 NUL 之后的部分不会被剪贴板保存。
fn clipboard_actual_text(text: &str) -> &str {
    match text.find('\0') {
        Some(index) => &text[..index],
        None => text,
    }
}

/// 直接写入系统剪贴板，并返回实际写入的 UTF-16 单元数量。
///
/// 不经过后台暂存：Windows 剪贴板实际能保存什么就写入什么。若源文本以 NUL
/// 开头，实际写入内容为空，调用方应据此显示复制失败提示。
pub fn set_clipboard_text(text: &str) -> Result<usize, BackendError> {
    let actual = clipboard_actual_text(text);
    let units: Vec<u16> = actual.encode_utf16().chain(core::iter::once(0)).collect();
    let bytes = units.len() * size_of::<u16>();
    let mut open_error = None;
    let mut opened = false;
    for attempt in 0..5 {
        if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
            opened = true;
            break;
        }
        open_error = Some(io::Error::last_os_error());
        if attempt + 1 < 5 {
            thread::sleep(Duration::from_millis(5));
        }
    }
    if !opened {
        return Err(open_error
            .map(|error| BackendError::other(error.to_string()))
            .unwrap_or_else(|| BackendError::other("clipboard is busy")));
    }
    let _close_clipboard = std::mem::DropGuard::new((), |()| unsafe {
        CloseClipboard();
    });
    let result = (|| -> Result<(), BackendError> {
        unsafe {
            if EmptyClipboard() == 0 {
                return Err(BackendError::last_os("Win32"));
            }
            let memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if memory.is_null() {
                return Err(BackendError::last_os("Win32"));
            }
            let pointer = GlobalLock(memory).cast::<u16>();
            if pointer.is_null() {
                let error = BackendError::last_os("Win32");
                let _ = GlobalFree(memory);
                return Err(error);
            }
            ptr::copy_nonoverlapping(units.as_ptr(), pointer, units.len());
            GlobalUnlock(memory);
            if SetClipboardData(CF_UNICODETEXT, memory).is_null() {
                let error = BackendError::last_os("Win32");
                let _ = GlobalFree(memory);
                return Err(error);
            }
        }
        Ok(())
    })();
    result.map(|()| actual.encode_utf16().count())
}

#[cfg(test)]
mod clipboard_tests {
    use super::clipboard_actual_text;

    #[test]
    fn clipboard_text_stops_at_first_nul() {
        assert_eq!(clipboard_actual_text("\0\0AB"), "");
        assert_eq!(clipboard_actual_text("AB\0CD"), "AB");
        assert_eq!(clipboard_actual_text("plain"), "plain");
    }
}

/// 读取持久化的环境变量值：优先当前用户环境，其次系统环境；最后回退进程环境。
pub fn read_environment_variable(name: &str) -> Option<String> {
    crate::windows::kernel::system::registry_string(
        windows_registry::CURRENT_USER,
        "Environment",
        name,
    )
    .or_else(|| {
        crate::windows::kernel::system::registry_string(
            windows_registry::LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            name,
        )
    })
    .or_else(|| std::env::var(name).ok())
}

/// 更新当前用户环境变量，并广播 WM_SETTINGCHANGE 让其他程序重新读取环境。
pub fn set_environment_variable(name: &str, value: Option<&str>) -> Result<(), BackendError> {
    use windows_sys::Win32::System::Registry::KEY_SET_VALUE;
    let key = windows_registry::CURRENT_USER
        .options()
        .access(KEY_SET_VALUE)
        .open("Environment")
        .map_err(|error| BackendError::other(error.to_string()))?;
    if let Some(value) = value {
        key.set_string(name, value)
            .map_err(|error| BackendError::other(error.to_string()))?;
    } else {
        match key.remove_value(name) {
            Ok(()) => {}
            Err(error)
                if crate::windows::storage::registry_ext::is_missing_key_code(error.code().0) => {}
            Err(error) => return Err(BackendError::other(error.to_string())),
        }
    }
    let name = wide(name);
    let value = value.map(wide);
    let ok = unsafe {
        SetEnvironmentVariableW(
            name.as_ptr(),
            value
                .as_ref()
                .map(|value| value.as_ptr())
                .unwrap_or(ptr::null()),
        )
    };
    if ok == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    let parameter = wide("Environment");
    let mut result = 0usize;
    let ok = unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            parameter.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            5000,
            &mut result,
        )
    };
    if ok == 0 {
        return Err(BackendError::last_os("SendMessageTimeoutW"));
    }
    Ok(())
}

pub fn flush_dns() -> Result<(), BackendError> {
    let ok = unsafe { DnsFlushResolverCache() };
    if ok != 0 {
        Ok(())
    } else {
        Err(BackendError::last_os("Win32"))
    }
}

/// Resolves the configured tool library folder, expanding `%VAR%` placeholders.
pub fn repo_root(repo_dir: &str) -> PathBuf {
    let expanded = expand_windows_env(repo_dir.trim());
    if expanded.trim().is_empty() {
        env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join("OpenSysView")
            .join("files")
    } else {
        PathBuf::from(expanded)
    }
}

/// Splits a repository `exec` entry into its program and optional arguments.
///
/// Most entries are plain relative paths. A few legacy entries append arguments
/// with `:` (`foo.exe:/arg`); absolute drive paths are left untouched.
pub fn split_tool_exec(exec: &str) -> (String, String) {
    let exec = exec.trim();
    if let Some((program, args)) = exec.split_once(':') {
        let left = program.trim();
        let looks_like_file = left.ends_with(".exe")
            || left.ends_with(".bat")
            || left.ends_with(".cmd")
            || left.ends_with(".msi")
            || left.ends_with(".reg")
            || left.ends_with(".lnk");
        if looks_like_file && !args.trim().is_empty() {
            return (left.to_owned(), args.trim().to_owned());
        }
    }
    if crate::windows::support::url_util::is_http_url(exec) {
        return (exec.to_owned(), String::new());
    }
    (exec.to_owned(), String::new())
}

/// Returns the resolved executable path and argument string for file-based tools.
pub fn tool_exec_target(
    entry: &crate::domain::toolrepo::ToolEntry,
    repo_dir: &str,
) -> Option<(PathBuf, String)> {
    if matches!(entry.kind, 5 | 6 | 8) {
        return None;
    }
    let (program, args) = split_tool_exec(&entry.exec);
    if program.is_empty() {
        return None;
    }
    let root = repo_root(repo_dir);
    let path = Path::new(&program);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    };
    Some((path, args))
}

/// Returns the working directory associated with a tool, falling back to repo root.
pub fn tool_workdir(entry: &crate::domain::toolrepo::ToolEntry, repo_dir: &str) -> PathBuf {
    let root = repo_root(repo_dir);
    if entry.kind == 6 && !entry.exec.trim().is_empty() {
        let path = Path::new(entry.exec.trim());
        return if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
    }
    if let Some((path, _)) = tool_exec_target(entry, repo_dir) {
        if path.is_dir() {
            return path;
        }
        if let Some(parent) = path.parent() {
            return parent.to_path_buf();
        }
    }
    root
}

pub(crate) fn spawn_process(
    program: &str,
    args: &str,
    cwd: Option<&Path>,
    hidden: bool,
) -> Result<(), BackendError> {
    let program = program.trim();
    if program.is_empty() && args.trim().is_empty() {
        return Err(BackendError::invalid_request("program"));
    }
    let program_path = Path::new(program);
    let has_path = program.contains(['\\', '/']) || program_path.is_absolute();
    if !hidden && !has_path && !program_path.exists() {
        return shell_execute(
            program,
            (!args.trim().is_empty()).then_some(args.trim()),
            cwd,
        );
    }
    let rendered_program = if program.contains(char::is_whitespace) && !program.starts_with('"') {
        format!("\"{program}\"")
    } else {
        program.to_owned()
    };
    let mut command_line = rendered_program;
    if !args.trim().is_empty() {
        if !command_line.is_empty() {
            command_line.push(' ');
        }
        command_line.push_str(args.trim());
    }
    if !hidden {
        let ext = program_path
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(ext.as_str(), "msi" | "reg" | "bat" | "cmd" | "lnk") {
            return shell_execute(
                program,
                (!args.trim().is_empty()).then_some(args.trim()),
                cwd,
            );
        }
    }
    let program_wide = wide(program);
    let mut command_wide = wide(&command_line);
    let cwd_wide = cwd.map(wide);
    let mut startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        dwFlags: STARTF_USESHOWWINDOW,
        wShowWindow: if hidden {
            SW_HIDE as u16
        } else {
            SW_SHOWNORMAL as u16
        },
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    let flags = if hidden { CREATE_NO_WINDOW } else { 0 };
    let ok = unsafe {
        CreateProcessW(
            program_wide.as_ptr(),
            command_wide.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            flags,
            ptr::null(),
            cwd_wide
                .as_ref()
                .map(|value| value.as_ptr())
                .unwrap_or(ptr::null()),
            &mut startup,
            &mut info,
        )
    };
    if ok == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    if !info.hThread.is_null() {
        drop(Handle(info.hThread));
    }
    if !info.hProcess.is_null() {
        drop(Handle(info.hProcess));
    }
    Ok(())
}

fn quote_argument_if_needed(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|ch| ch.is_whitespace() || ch == '"') {
        arg.to_owned()
    } else {
        quote(OsStr::new(arg))
    }
}

pub(crate) fn split_command_line(command: &str) -> Option<(String, String)> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let command_wide = wide(trimmed);
    let mut argc = 0i32;
    let argv = unsafe { CommandLineToArgvW(command_wide.as_ptr(), &mut argc) };
    if argv.is_null() || argc <= 0 {
        return None;
    }
    unsafe fn argv_string(ptr: *const u16) -> String {
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
    }
    let program = unsafe { argv_string(*argv) };
    let mut args = Vec::with_capacity(argc.saturating_sub(1) as usize);
    for index in 1..argc as usize {
        let arg = unsafe { argv_string(*argv.add(index)) };
        args.push(quote_argument_if_needed(&arg));
    }
    let _ = unsafe { LocalFree(argv as *mut c_void) };
    Some((program, args.join(" ")))
}

fn cmd_exe() -> String {
    env::var("ComSpec").unwrap_or_else(|_| "C:\\Windows\\System32\\cmd.exe".to_owned())
}

fn terminate_explorer_processes() -> Result<usize, BackendError> {
    let snapshot = crate::windows::process::process::snapshot_processes()
        .map_err(|error| BackendError::other(error.to_string()))?;
    let mut active = Vec::new();
    let mut errors = Vec::new();
    for (pid, _, name) in snapshot {
        if !name.eq_ignore_ascii_case("explorer.exe") {
            continue;
        }
        let raw = unsafe { OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, 0, pid) };
        match Handle::new(raw) {
            Ok(handle) => {
                if unsafe { TerminateProcess(handle.0, 1) } == 0 {
                    let error = io::Error::last_os_error();
                    if error.raw_os_error() != Some(ERROR_INVALID_PARAMETER as i32) {
                        errors.push(format!("explorer.exe ({pid}): {error}"));
                    }
                } else {
                    active.push((pid, handle));
                }
            }
            Err(error) => {
                if error.raw_os_error() != Some(ERROR_INVALID_PARAMETER as i32) {
                    errors.push(format!("explorer.exe ({pid}): {error}"));
                }
            }
        }
    }
    for (_, handle) in &active {
        unsafe { WaitForSingleObject(handle.0, 5000) };
    }
    if active.is_empty() && !errors.is_empty() {
        return Err(BackendError::other(errors.join("; ")));
    }
    if !errors.is_empty() {
        log::warn!("部分资源管理器进程终止失败：{}", errors.join("; "));
    }
    Ok(active.len())
}

fn restart_explorer_process() -> Result<(), BackendError> {
    if let Err(error) = terminate_explorer_processes() {
        log::warn!("结束资源管理器进程失败（可能未运行）：{error}");
    }
    shell_execute("explorer.exe", None, None)
}

fn lock_workstation() -> Result<(), BackendError> {
    let ok = unsafe { LockWorkStation() };
    if ok == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(())
    }
}

fn exit_windows(flags: u32) -> Result<(), BackendError> {
    if let Err(error) = enable_privilege("SeShutdownPrivilege") {
        log::warn!("无法启用 SeShutdownPrivilege：{error}");
    }
    let ok = unsafe { ExitWindowsEx(flags, 0) };
    if ok == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(())
    }
}

fn broadcast_monitor_power_off() -> Result<(), BackendError> {
    let mut result = 0usize;
    let ok = unsafe {
        SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SYSCOMMAND,
            SC_MONITORPOWER as usize,
            2isize as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        )
    };
    if ok == 0 {
        return Err(BackendError::last_os("SendMessageTimeoutW"));
    }
    Ok(())
}

fn launch_system_tool_entry(
    entry: &crate::domain::toolrepo::ToolEntry,
) -> Result<(), BackendError> {
    let name = entry.name.as_str();
    if name == "fastreboot" {
        return exit_windows(EWX_REBOOT | EWX_FORCE);
    }
    if name == "fastpoweroff" {
        return exit_windows(EWX_POWEROFF | EWX_FORCE);
    }
    if name == "closemon" {
        return broadcast_monitor_power_off();
    }
    if name == "killexplorer" {
        return terminate_explorer_processes().map(|_| ());
    }
    if name == "resetexplorer" {
        return restart_explorer_process();
    }
    if name == "lock" {
        return lock_workstation();
    }
    let expanded = expand_windows_env(entry.exec.trim());
    if expanded.is_empty() {
        return Err(BackendError::invalid_request("program"));
    }
    let (program, args) = split_command_line(&expanded).unwrap_or_default();
    spawn_process(&program, &args, None, false)
}

/// Launches a tool entry from the tool repository according to its configured type.
pub fn launch_tool_entry(
    entry: &crate::domain::toolrepo::ToolEntry,
    repo_dir: &str,
) -> Result<(), BackendError> {
    let root = repo_root(repo_dir);
    match entry.kind {
        0 | 1 => {
            let (path, args) = tool_exec_target(entry, repo_dir)
                .ok_or_else(|| BackendError::invalid_request("program"))?;
            if !path.exists() {
                return Err(BackendError::not_found("tool_path"));
            }
            let parent = path.parent().unwrap_or(&root);
            spawn_process(
                &path.to_string_lossy(),
                &args,
                Some(parent),
                entry.kind == 1,
            )
        }
        2 | 3 | 4 | 9 => {
            let (path, args) = tool_exec_target(entry, repo_dir)
                .ok_or_else(|| BackendError::invalid_request("program"))?;
            if !path.exists() {
                return Err(BackendError::not_found("tool_path"));
            }
            let parent = path.parent().unwrap_or(&root);
            let keep = entry.kind == 3 || entry.kind == 9;
            let hidden = entry.kind == 4;
            let exe = quote(path.as_os_str());
            let inner = if args.is_empty() {
                exe
            } else {
                format!("{exe} {args}")
            };
            let command = format!(
                "/{keep_flag} \"{inner}\"",
                keep_flag = if keep { "k" } else { "c" }
            );
            spawn_process(&cmd_exe(), &command, Some(parent), hidden)
        }
        5 => launch_system_tool_entry(entry),
        6 => {
            let target = if entry.exec.trim().is_empty() {
                root
            } else {
                let path = Path::new(entry.exec.trim());
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    root.join(path)
                }
            };
            open_folder(&target.to_string_lossy())
        }
        7 => {
            let cwd = tool_workdir(entry, repo_dir);
            spawn_process(&cmd_exe(), "/k", Some(&cwd), false)
        }
        8 => {
            let url = if !entry.exec.trim().is_empty() {
                entry.exec.trim()
            } else {
                entry.uri.trim()
            };
            if url.is_empty() {
                return Err(BackendError::invalid_request("program"));
            }
            shell_execute(url, None, None)
        }
        _ => Err(BackendError::invalid_request("program")),
    }
}

pub fn open_cmd_prompt(path: &Path) -> Result<(), BackendError> {
    spawn_process(&cmd_exe(), "/k", Some(path), false)
}

fn desktop_dir() -> Result<PathBuf, BackendError> {
    unsafe {
        let mut raw: *mut u16 = ptr::null_mut();
        let hr = SHGetKnownFolderPath(&FOLDERID_Desktop, 0, ptr::null_mut(), &mut raw);
        if hr < 0 || raw.is_null() {
            return Err(BackendError::other(format!(
                "SHGetKnownFolderPath failed: 0x{hr:08X}"
            )));
        }
        let len = (0..).take_while(|index| *raw.add(*index) != 0).count();
        let path = String::from_utf16_lossy(std::slice::from_raw_parts(raw, len));
        use windows::Win32::System::Com::CoTaskMemFree;
        CoTaskMemFree(Some(raw as *const c_void));
        Ok(PathBuf::from(path))
    }
}

fn sanitize_file_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|ch| {
            if matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                ch
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        "Tool".into()
    } else {
        trimmed.to_owned()
    }
}

/// Creates a desktop shortcut for a tool entry (`.lnk` for executables, `.url` for websites).
pub fn create_tool_desktop_shortcut(
    entry: &crate::domain::toolrepo::ToolEntry,
    repo_dir: &str,
) -> Result<PathBuf, BackendError> {
    let desktop = desktop_dir()?;
    let base = sanitize_file_name(entry.display_name());
    if entry.kind == 8 {
        let url = if !entry.exec.trim().is_empty() {
            entry.exec.trim()
        } else {
            entry.uri.trim()
        };
        let path = desktop.join(format!("{base}.url"));
        let contents = format!("[InternetShortcut]\r\nURL={url}\r\n");
        crate::services::atomic_file::atomic_write(&path, contents.as_bytes())
            .map_err(|error| BackendError::io("write desktop shortcut", error))?;
        return Ok(path);
    }
    if entry.kind == 5 {
        if entry.exec.trim().is_empty() {
            return Err(BackendError::invalid_request("program"));
        }
        let (program, args) =
            split_command_line(&expand_windows_env(entry.exec.trim())).unwrap_or_default();
        let path = desktop.join(format!("{base}.lnk"));
        create_lnk(
            &path,
            Path::new(&program),
            &args,
            Path::new(&program).parent(),
        )?;
        return Ok(path);
    }
    let (target, args) = tool_exec_target(entry, repo_dir)
        .ok_or_else(|| BackendError::invalid_request("program"))?;
    if !target.exists() {
        return Err(BackendError::not_found("tool_path"));
    }
    let path = desktop.join(format!("{base}.lnk"));
    let root = repo_root(repo_dir);
    let workdir = target.parent().unwrap_or(root.as_path());
    create_lnk(&path, &target, &args, Some(workdir))?;
    Ok(path)
}

fn create_lnk(
    shortcut: &Path,
    target: &Path,
    args: &str,
    workdir: Option<&Path>,
) -> Result<(), BackendError> {
    use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, IPersistFile};
    use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};
    use windows::core::{Interface, PCWSTR};
    ensure_com();
    let link: IShellLinkW = unsafe { CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER) }
        .map_err(|error| {
            BackendError::other(format!("CoCreateInstance(ShellLink) failed: {error}"))
        })?;
    let target_wide = wide(target);
    unsafe { link.SetPath(PCWSTR::from_raw(target_wide.as_ptr())) }
        .map_err(|error| BackendError::other(format!("IShellLink::SetPath failed: {error}")))?;
    if !args.is_empty() {
        let args_wide = wide(args);
        unsafe { link.SetArguments(PCWSTR::from_raw(args_wide.as_ptr())) }.map_err(|error| {
            BackendError::other(format!("IShellLink::SetArguments failed: {error}"))
        })?;
    }
    if let Some(workdir) = workdir {
        let dir_wide = wide(workdir);
        unsafe { link.SetWorkingDirectory(PCWSTR::from_raw(dir_wide.as_ptr())) }.map_err(
            |error| BackendError::other(format!("IShellLink::SetWorkingDirectory failed: {error}")),
        )?;
    }
    let icon_wide = wide(target);
    if let Err(error) = unsafe { link.SetIconLocation(PCWSTR::from_raw(icon_wide.as_ptr()), 0) } {
        log::warn!("无法设置快捷方式的图标：{error}；快捷方式仍将继续创建");
    }
    let persist: IPersistFile = link.cast().map_err(|error| {
        BackendError::other(format!("QueryInterface(IPersistFile) failed: {error}"))
    })?;
    let path_wide = wide(shortcut);
    unsafe { persist.Save(PCWSTR::from_raw(path_wide.as_ptr()), true) }
        .map_err(|error| BackendError::other(format!("IPersistFile::Save failed: {error}")))?;
    Ok(())
}

/// 系统工具名称到可执行文件的映射（来自工具库内置系统工具）。
fn system_tool(name: &str) -> Option<(&'static str, Option<&'static str>)> {
    Some(match name {
        "CMD" | "SystemCMD" => ("cmd.exe", None),
        "PowerShell" => ("powershell.exe", None),
        "任务管理器" => ("taskmgr.exe", None),
        "注册表" => ("regedit.exe", None),
        "计算器" => ("calc.exe", None),
        "系统信息" => ("msinfo32.exe", None),
        "系统版本" => ("winver.exe", None),
        "服务管理" => ("services.msc", None),
        "设备管理" => ("devmgmt.msc", None),
        "磁盘管理" => ("diskmgmt.msc", None),
        "事件查看" => ("eventvwr.msc", None),
        "计划任务" => ("taskschd.msc", None),
        "防火墙" => ("wf.msc", None),
        "组策略" => ("gpedit.msc", None),
        "用户管理" => ("lusrmgr.msc", None),
        "共享文件夹" => ("fsmgmt.msc", None),
        "安全策略" => ("secpol.msc", None),
        "证书管理" => ("certmgr.msc", None),
        "性能监视" => ("perfmon.exe", None),
        "资源监视" => ("resmon.exe", None),
        "程序管理" => ("appwiz.cpl", None),
        "电源设置" => ("powercfg.cpl", None),
        "性能设置" => ("SystemPropertiesPerformance.exe", None),
        "时间日期" => ("timedate.cpl", None),
        "代理设置" => ("inetcpl.cpl", Some(",,4")),
        "网络连接" => ("ncpa.cpl", None),
        "桌面图标" => ("control.exe", Some("desk.cpl,,0")),
        "壁纸" => ("control.exe", Some("desk.cpl,,1")),
        "环境变量" => ("rundll32.exe", Some("sysdm.cpl,EditEnvironmentVariables")),
        "凭据管理" => ("control.exe", Some("/name Microsoft.CredentialManager")),
        "UAC设置" => ("UserAccountControlSettings.exe", None),
        "Hosts文件" => (
            "notepad.exe",
            Some("C:\\Windows\\System32\\drivers\\etc\\hosts"),
        ),
        "IPv4" => ("ncpa.cpl", None),
        "IPv6" => ("ncpa.cpl", None),
        _ => return None,
    })
}

fn find_repo_tool(repo_dir: &str, name: &str) -> Option<PathBuf> {
    if repo_dir.trim().is_empty() {
        return None;
    }
    let base = Path::new(repo_dir);
    let clean = name
        .split_whitespace()
        .next()
        .unwrap_or(name)
        .trim_end_matches("*32")
        .trim_end_matches("*64");
    let mut candidates = vec![
        base.join(format!("{clean}.exe")),
        base.join(clean).join(format!("{clean}.exe")),
        base.join(clean),
    ];
    if clean != name {
        candidates.push(base.join(format!("{name}.exe")));
    }
    candidates.into_iter().find(|path| path.exists())
}

/// 启动工具库中的工具：先查内置系统工具映射，再在配置的工具库目录中查找。
pub fn launch_tool(name: &str, repo_dir: &str) -> Result<(), BackendError> {
    if name == "关闭显示器" {
        return broadcast_monitor_power_off();
    }
    if name == "结束资源管理器" {
        return terminate_explorer_processes().map(|_| ());
    }
    if name == "重启资源管理器" {
        return restart_explorer_process();
    }
    if name == "系统锁定" {
        return lock_workstation();
    }
    if name == "注销登录" {
        return exit_windows(EWX_LOGOFF);
    }
    if name == "快速重启" {
        return exit_windows(EWX_REBOOT | EWX_FORCE);
    }
    if name == "快速关机" {
        return exit_windows(EWX_POWEROFF | EWX_FORCE);
    }
    if let Some((program, params)) = system_tool(name) {
        return shell_execute(program, params, None);
    }
    let Some(path) = find_repo_tool(repo_dir, name) else {
        return Err(BackendError::not_found("tool_path"));
    };
    shell_execute(&path.to_string_lossy(), None, path.parent())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_handles_quotes_and_trailing_backslashes() {
        assert_eq!(quote(OsStr::new(r#"a "b" c\"#)), r#""a \"b\" c\\""#);
    }

    #[test]
    fn split_command_line_preserves_quoted_program_and_arguments() {
        let (program, args) =
            split_command_line(r#""C:\Program Files\Tool\app.exe" --flag "a b""#).unwrap();
        assert_eq!(program, r"C:\Program Files\Tool\app.exe");
        assert_eq!(args, r#"--flag "a b""#);
        assert!(split_command_line("   ").is_none());
    }

    #[test]
    fn restart_args_replace_stale_markers_and_keep_kernel_mode_intent() {
        let args = restart_args(
            [
                std::ffi::OsString::from("scan.exe"),
                std::ffi::OsString::from(RESTART_MARKER),
                std::ffi::OsString::from("--nav=old"),
                std::ffi::OsString::from("--kernel-mode=configured"),
            ],
            Some("{\"page\":1}"),
            Some(true),
        );
        assert_eq!(args[0], r#""scan.exe""#);
        assert!(args.contains(&"--kernel-mode=defaults".to_owned()));
        assert!(!args.contains(&"--kernel-mode=configured".to_owned()));
        assert!(args.contains(&"--replace".to_owned()));
        assert_eq!(args.iter().filter(|arg| *arg == "--replace").count(), 1);
        assert!(
            args.iter()
                .any(|arg| arg.trim_matches('"').starts_with("--nav="))
        );
        let parsed = parse_kernel_mode_restart_arg(&args);
        assert_eq!(parsed, Some(true));
    }

    #[test]
    fn kernel_mode_restart_arg_parses_only_known_values() {
        assert_eq!(
            parse_kernel_mode_restart_arg(&["--kernel-mode=defaults".to_owned()]),
            Some(true)
        );
        assert_eq!(
            parse_kernel_mode_restart_arg(&["--kernel-mode=configured".to_owned()]),
            Some(false)
        );
        assert_eq!(
            parse_kernel_mode_restart_arg(&["--kernel-mode=unknown".to_owned()]),
            None
        );
        assert_eq!(parse_kernel_mode_restart_arg(&[]), None);
    }

    #[test]
    fn shell_link_writes_a_shortcut_file() {
        let path =
            std::env::temp_dir().join(format!("opensysview-shortcut-{}.lnk", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let target = Path::new(r"C:\Windows\System32\notepad.exe");
        create_lnk(&path, target, "", target.parent()).unwrap();
        let data = std::fs::read(&path).unwrap();
        assert!(data.len() > 32);
        let _ = std::fs::remove_file(&path);
    }
}
