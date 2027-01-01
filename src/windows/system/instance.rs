//! 单实例互斥量。

use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE,
};

use super::super::wide;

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
