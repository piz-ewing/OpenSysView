//! 单实例互斥量与已有主窗口激活。

use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM,
    LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, IsWindowVisible, SW_RESTORE, SetForegroundWindow, ShowWindowAsync,
};

use super::super::wide;
use super::app_window;

pub struct InstanceGuard(HANDLE);

impl Drop for InstanceGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

pub enum Acquire {
    Acquired(InstanceGuard),
    AlreadyRunning,
}

pub const MUTEX_NAME: &str = "Local\\OpenSysView.SingleInstance";

struct MutexSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
    attributes: SECURITY_ATTRIBUTES,
}

impl MutexSecurity {
    /// 显式允许所有用户访问，并标记为低完整性对象，确保管理员和非管理员实例
    /// 看到的是同一个命名互斥体。
    fn new() -> Option<Self> {
        let sddl = wide("D:(A;;GA;;;WD)S:(ML;;NW;;;LW)");
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 || descriptor.is_null() {
            return None;
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        Some(Self {
            descriptor,
            attributes,
        })
    }
}

impl Drop for MutexSecurity {
    fn drop(&mut self) {
        if !self.descriptor.is_null() {
            unsafe {
                LocalFree(self.descriptor as _);
            }
        }
    }
}

fn create_mutex(name: &str) -> (HANDLE, u32) {
    let name = wide(name);
    let security = MutexSecurity::new();
    if security.is_none() {
        log::warn!("Failed to build shared mutex security descriptor; using default security");
    }
    let attributes = security
        .as_ref()
        .map(|security| &security.attributes as *const SECURITY_ATTRIBUTES)
        .unwrap_or(ptr::null());
    let handle = unsafe { CreateMutexW(attributes, 0, name.as_ptr()) };
    let error = unsafe { GetLastError() };
    (handle, error)
}

/// 只探测命名互斥量是否已存在，不创建也不持有它。
pub fn is_running() -> bool {
    let name = wide(MUTEX_NAME);
    let handle = unsafe { OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, 0, name.as_ptr()) };
    if !handle.is_null() {
        drop(InstanceGuard(handle));
        return true;
    }
    unsafe { GetLastError() == ERROR_ACCESS_DENIED }
}

/// 创建命名互斥量；若同名互斥量已存在说明已有实例在运行。
pub fn acquire(name: &str) -> Acquire {
    let (handle, error) = create_mutex(name);
    if handle.is_null() {
        if error == ERROR_ACCESS_DENIED {
            return Acquire::AlreadyRunning;
        }
        // 无法创建互斥量时不阻止程序启动。
        return Acquire::Acquired(InstanceGuard(ptr::null_mut()));
    }
    if error == ERROR_ALREADY_EXISTS {
        drop(InstanceGuard(handle));
        Acquire::AlreadyRunning
    } else {
        Acquire::Acquired(InstanceGuard(handle))
    }
}

/// 重启替换实例加入已有互斥体：即使互斥体已存在也保留自身的句柄，
/// 旧实例退出后命名互斥体不会消失，从而持续保证单实例。
pub fn join_existing(name: &str) -> Option<InstanceGuard> {
    let (handle, _) = create_mutex(name);
    if handle.is_null() {
        None
    } else {
        Some(InstanceGuard(handle))
    }
}

unsafe extern "system" fn find_main_window(hwnd: HWND, lparam: LPARAM) -> i32 {
    let state = unsafe { &mut *(lparam as *mut (HWND, bool)) };
    let mut buffer = [0u16; 256];
    let len = unsafe { GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32) };
    if len <= 0 {
        return 1;
    }
    let title = String::from_utf16_lossy(&buffer[..len as usize]);
    if !title.starts_with("OpenSysView") {
        return 1;
    }
    let visible = unsafe { IsWindowVisible(hwnd) } != 0;
    if state.0.is_null() || (visible && !state.1) {
        state.0 = hwnd;
        state.1 = visible;
    }
    if visible { 0 } else { 1 }
}

fn existing_main_window() -> isize {
    let mut state: (HWND, bool) = (ptr::null_mut(), false);
    unsafe {
        EnumWindows(Some(find_main_window), &mut state as *mut _ as LPARAM);
    }
    state.0 as isize
}

/// 激活已有实例，并在有命令行动作时通过 WM_COPYDATA 转发。
pub fn notify_existing(args: &[String]) -> bool {
    let hwnd = existing_main_window();
    if hwnd == 0 {
        return false;
    }
    let sent = if args.is_empty() {
        app_window::post_show(hwnd)
    } else {
        app_window::send_command_line(hwnd, args)
    };
    if !sent {
        unsafe {
            ShowWindowAsync(hwnd as HWND, SW_RESTORE);
            SetForegroundWindow(hwnd as HWND);
        }
    }
    sent
}
