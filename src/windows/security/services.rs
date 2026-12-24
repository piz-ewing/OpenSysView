//! Windows 服务管理：SCM 枚举、配置查询与控制。

use crate::application::error::BackendError;
use crate::windows::process::process_details::{VersionInfo, version_info_cached};
use crate::windows::{expand_windows_env, is_microsoft_company, resolve_executable_path, wide};
use cpui::t;
use std::collections::HashMap;
use std::path::Path;
use std::ptr;
use std::time::Duration;
use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, HANDLE};
use windows_sys::Win32::System::Registry::KEY_READ;
use windows_sys::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, ControlService, DeleteService,
    ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx, SC_ENUM_PROCESS_INFO,
    SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_AUTO_START,
    SERVICE_BOOT_START, SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_DISABLED,
    SERVICE_DRIVER, SERVICE_NO_CHANGE, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING,
    SERVICE_STATE_ALL, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_SYSTEM_START, SERVICE_WIN32, SERVICE_WIN32_OWN_PROCESS, SERVICE_WIN32_SHARE_PROCESS,
    StartServiceW,
};

#[derive(Clone, Debug)]
pub struct ServiceEntry {
    pub name: String,
    pub display_name: String,
    pub kind: String,
    pub state: String,
    pub start_type: String,
    pub pid: u32,
    pub path: String,
    pub module: String,
    pub company: String,
    pub version: String,
    pub description: String,
    pub missing: bool,
    pub disabled: bool,
    pub icon_path: String,
}

#[derive(Clone)]
pub struct ServiceList {
    pub rows: Vec<Vec<String>>,
    pub row_classes: Vec<Option<&'static str>>,
    pub icon_paths: Vec<String>,
    pub use_error_icon: Vec<bool>,
}

fn service_type_text(value: u32) -> String {
    let mut parts = Vec::new();
    if value & SERVICE_WIN32_OWN_PROCESS != 0 {
        parts.push("独立进程");
    } else if value & SERVICE_WIN32_SHARE_PROCESS != 0 {
        parts.push("共享进程");
    }
    if value & SERVICE_DRIVER != 0 {
        parts.push("驱动");
    }
    if value & 0x100 != 0 {
        parts.push("交互");
    }
    if parts.is_empty() {
        format!("0x{value:X}")
    } else {
        parts.join("|")
    }
}

fn service_state_text(state: u32) -> &'static str {
    match state {
        SERVICE_RUNNING => "正在运行",
        SERVICE_STOPPED => "已停止",
        SERVICE_START_PENDING => "正在启动",
        SERVICE_STOP_PENDING => "正在停止",
        _ => "其他",
    }
}

fn start_type_text(value: u32) -> String {
    match value {
        SERVICE_BOOT_START => "引导",
        SERVICE_SYSTEM_START => "系统",
        SERVICE_AUTO_START => "自动",
        SERVICE_DEMAND_START => "手动",
        SERVICE_DISABLED => "禁用",
        _ => "未知",
    }
    .to_owned()
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    unsafe { String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)) }
}

fn read_service_dll(service: &str) -> Option<String> {
    let path = format!(r"SYSTEM\CurrentControlSet\Services\{service}\Parameters");
    let key = windows_registry::LOCAL_MACHINE
        .options()
        .access(KEY_READ)
        .wow64_64()
        .open(&path)
        .ok()?;
    let value = key.get_string("ServiceDll").ok()?;
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(expand_windows_env(value))
    }
}

/// SCM / Service 句柄的 RAII 包装：离开作用域统一 CloseServiceHandle。
pub(crate) struct ScHandle(HANDLE);

impl ScHandle {
    pub(crate) fn from_raw(handle: HANDLE) -> Self {
        Self(handle)
    }

    pub(crate) fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for ScHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseServiceHandle(self.0) };
        }
    }
}

fn query_service_config(manager: HANDLE, name: &str) -> Result<(u32, u32, String), BackendError> {
    let service_name = wide(name);
    let service = unsafe { OpenServiceW(manager, service_name.as_ptr(), 0x0001) };
    if service.is_null() {
        return Err(BackendError::last_os("Win32"));
    }
    let service = ScHandle(service);
    let mut needed = 0u32;
    unsafe {
        QueryServiceConfigW(service.raw(), ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    let mut buffer = vec![0u8; needed as usize];
    let ok = unsafe {
        QueryServiceConfigW(
            service.raw(),
            buffer.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW,
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    let config = unsafe { &*(buffer.as_ptr() as *const QUERY_SERVICE_CONFIGW) };
    let path = unsafe { wide_ptr_to_string(config.lpBinaryPathName) };
    Ok((config.dwServiceType, config.dwStartType, path))
}

pub fn list_services() -> Result<Vec<ServiceEntry>, BackendError> {
    unsafe {
        let manager = OpenSCManagerW(
            ptr::null(),
            ptr::null(),
            SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE,
        );
        if manager.is_null() {
            return Err(BackendError::last_os("Win32"));
        }
        let manager = ScHandle(manager);
        let mut needed = 0u32;
        let mut returned = 0u32;
        let mut resume = 0u32;
        let mut buffer = vec![0u8; 256 * 1024];
        let ok = loop {
            let ok = EnumServicesStatusExW(
                manager.raw(),
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut needed,
                &mut returned,
                &mut resume,
                ptr::null(),
            );
            if ok != 0 {
                break true;
            }
            let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if error == ERROR_MORE_DATA && needed > buffer.len() as u32 {
                buffer = vec![0u8; needed as usize];
                resume = 0;
                continue;
            }
            break false;
        };
        if !ok {
            return Err(BackendError::last_os("Win32"));
        }
        let mut entries = Vec::new();
        let mut version_cache: HashMap<String, VersionInfo> = HashMap::new();
        let mut config_failures = 0usize;
        let mut first_config_error = String::new();
        let records = buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW;
        for index in 0..returned as usize {
            let record = ptr::read_unaligned(records.add(index));
            let status: SERVICE_STATUS_PROCESS = record.ServiceStatusProcess;
            // Skip per-session user service instances (e.g. AarSvc_7fc54); they are
            // runtime instances of user services, not standalone service entries.
            if status.dwServiceType & 0x0080 != 0 {
                continue;
            }
            let name = wide_ptr_to_string(record.lpServiceName);
            let display_name = wide_ptr_to_string(record.lpDisplayName);
            let (kind, start_type, path) = match query_service_config(manager.raw(), &name) {
                Ok(config) => config,
                Err(error) => {
                    config_failures += 1;
                    if first_config_error.is_empty() {
                        first_config_error = error.to_string();
                    }
                    (status.dwServiceType, 0, String::new())
                }
            };
            let service_dll = read_service_dll(&name).unwrap_or_default();
            let exe_path = resolve_executable_path(&path);
            let exe_exists = !exe_path.is_empty() && Path::new(&exe_path).is_file();
            let module_exists = !service_dll.is_empty() && Path::new(&service_dll).is_file();
            let module = if !service_dll.is_empty() {
                service_dll.clone()
            } else if !exe_path.is_empty() {
                exe_path.clone()
            } else {
                String::new()
            };
            let source = if module_exists {
                service_dll.as_str()
            } else if exe_exists {
                exe_path.as_str()
            } else {
                ""
            };
            let info = if source.is_empty() {
                VersionInfo::default()
            } else {
                version_info_cached(&mut version_cache, source).clone()
            };
            let missing = (!path.trim().is_empty() && !exe_exists)
                || (!service_dll.is_empty() && !module_exists);
            let description = if missing {
                t!("file_not_found_marker").to_string()
            } else {
                info.description
            };
            let icon_path = if exe_exists {
                exe_path
            } else if module_exists {
                service_dll
            } else {
                String::new()
            };
            entries.push(ServiceEntry {
                name,
                display_name,
                kind: service_type_text(kind),
                state: service_state_text(status.dwCurrentState).to_owned(),
                start_type: start_type_text(start_type),
                pid: status.dwProcessId,
                path,
                module,
                company: info.company,
                version: info.version,
                description,
                missing,
                disabled: start_type == SERVICE_DISABLED,
                icon_path,
            });
        }
        if config_failures > 0 {
            log::warn!("无法读取部分服务的配置；这些服务的启动类型与路径将显示为空");
        }
        entries.sort_by_cached_key(|entry| entry.name.to_lowercase());
        Ok(entries)
    }
}

/// 服务行样式优先级：禁用 > 缺失 > 非微软黄色行；运行中再叠加名称列绿色。
/// 运行中的非微软服务同时具有黄色行背景和绿色名称块。
fn service_row_class(entry: &ServiceEntry) -> Option<&'static str> {
    if entry.disabled {
        return Some("row-gray");
    }
    if entry.missing {
        return Some("row-red");
    }
    let running = entry.state == service_state_text(SERVICE_RUNNING);
    let yellow = !is_microsoft_company(&entry.company);
    match (yellow, running) {
        (true, true) => Some("row-yellow row-green-name"),
        (true, false) => Some("row-yellow"),
        (false, true) => Some("row-green-name"),
        (false, false) => None,
    }
}

pub fn service_rows() -> Result<ServiceList, BackendError> {
    let services = list_services()?;
    Ok(service_rows_from(services))
}

pub fn service_rows_from(services: Vec<ServiceEntry>) -> ServiceList {
    let mut list = ServiceList {
        rows: Vec::with_capacity(services.len()),
        row_classes: Vec::with_capacity(services.len()),
        icon_paths: Vec::with_capacity(services.len()),
        use_error_icon: Vec::with_capacity(services.len()),
    };
    for entry in services {
        let class = service_row_class(&entry);
        list.rows.push(vec![
            entry.name,
            entry.display_name,
            entry.kind,
            entry.state,
            entry.start_type,
            if entry.pid == 0 {
                "-".into()
            } else {
                entry.pid.to_string()
            },
            entry.path,
            if entry.module.is_empty() {
                "-".into()
            } else {
                entry.module
            },
            entry.company,
            entry.version,
            entry.description,
        ]);
        list.row_classes.push(class);
        list.icon_paths.push(entry.icon_path);
        list.use_error_icon.push(entry.missing);
    }
    list
}

fn open_manager() -> Result<ScHandle, BackendError> {
    let manager = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(ScHandle(manager))
    }
}

fn open_service(manager: HANDLE, name: &str, access: u32) -> Result<ScHandle, BackendError> {
    let wide_name = wide(name);
    let service = unsafe { OpenServiceW(manager, wide_name.as_ptr(), access) };
    if service.is_null() {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(ScHandle(service))
    }
}

/// 轻量查询单个服务的原始状态与 PID；服务不存在返回 `None`。
pub fn service_status(name: &str) -> Result<Option<(u32, u32)>, BackendError> {
    let manager = open_manager()?;
    let wide_name = wide(name);
    let service = unsafe { OpenServiceW(manager.raw(), wide_name.as_ptr(), 0x0004) };
    if service.is_null() {
        let error = std::io::Error::last_os_error();
        let code = error.raw_os_error().unwrap_or(0);
        if code == 1060 {
            return Ok(None);
        }
        return Err(BackendError::other(error.to_string()));
    }
    let service = ScHandle(service);
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            service.raw(),
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    Ok(Some((status.dwCurrentState, status.dwProcessId)))
}

fn wait_state(service: HANDLE, wanted: u32) -> Result<(), BackendError> {
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    for _ in 0..60 {
        let ok = unsafe {
            QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(BackendError::last_os("Win32"));
        }
        if status.dwCurrentState == wanted {
            return Ok(());
        }
        if wanted == SERVICE_STOPPED && status.dwCurrentState == SERVICE_STOP_PENDING {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        if status.dwCurrentState == SERVICE_STOPPED && wanted != SERVICE_STOPPED {
            return Err(BackendError::other(format!(
                "服务启动失败：目标状态 {wanted}，实际状态 SERVICE_STOPPED（错误码 {}）",
                status.dwWin32ExitCode
            )));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(BackendError::other(format!(
        "等待服务状态超时：期望 {wanted}，当前 {}",
        status.dwCurrentState
    )))
}

pub fn start_service(name: &str) -> Result<(), BackendError> {
    let manager = open_manager()?;
    let service = open_service(manager.raw(), name, SERVICE_START | 0x0004)?;
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    if unsafe { StartServiceW(service.raw(), 0, ptr::null()) } == 0 {
        let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if error != 1056 {
            return Err(BackendError::from_raw_os_error(error));
        }
        let mut _status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed = 0u32;
        unsafe {
            QueryServiceStatusEx(
                service.raw(),
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            );
        }
    }
    wait_state(service.raw(), 4)
}

pub fn stop_service(name: &str) -> Result<(), BackendError> {
    let manager = open_manager()?;
    let service = open_service(manager.raw(), name, SERVICE_STOP | 0x0004)?;
    let mut status: windows_sys::Win32::System::Services::SERVICE_STATUS =
        unsafe { std::mem::zeroed() };
    let ok = unsafe { ControlService(service.raw(), SERVICE_CONTROL_STOP, &mut status) };
    if ok == 0 {
        let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if error != 1062 {
            return Err(BackendError::from_raw_os_error(error));
        }
    }
    wait_state(service.raw(), SERVICE_STOPPED)
}

pub fn restart_service(name: &str) -> Result<(), BackendError> {
    stop_service(name)?;
    start_service(name)
}

pub fn set_service_start_type(name: &str, start_type: u32) -> Result<(), BackendError> {
    let manager = open_manager()?;
    let service = open_service(manager.raw(), name, 0x0002 | 0x0004)?;
    let ok = unsafe {
        ChangeServiceConfigW(
            service.raw(),
            SERVICE_NO_CHANGE,
            start_type,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    if ok == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(())
    }
}

pub fn delete_service(name: &str) -> Result<(), BackendError> {
    let manager = open_manager()?;
    let service = open_service(manager.raw(), name, 0x00010000 | 0x0004)?;
    let ok = unsafe { DeleteService(service.raw()) };
    if ok == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(())
    }
}

pub fn start_type_auto() -> u32 {
    SERVICE_AUTO_START
}

pub fn start_type_demand() -> u32 {
    SERVICE_DEMAND_START
}

pub fn start_type_disabled() -> u32 {
    SERVICE_DISABLED
}

pub fn defender_service_rows() -> Result<Vec<Vec<String>>, BackendError> {
    let services = list_services()?;
    Ok(defender_service_rows_from(services))
}

pub fn defender_service_rows_from(services: Vec<ServiceEntry>) -> Vec<Vec<String>> {
    let snapshot = match crate::windows::process::process::snapshot_processes() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            log::warn!("无法获取进程快照：{error}；Defender 服务进程名将回退到服务路径解析");
            Vec::new()
        }
    };
    let names: std::collections::HashMap<u32, String> = snapshot
        .into_iter()
        .map(|(pid, _, name)| (pid, name))
        .collect();
    let mut rows = Vec::new();
    for service in services {
        let lower = service.name.to_lowercase();
        if !matches!(lower.as_str(), "windefend" | "wdnissvc" | "mdcoresvc") {
            continue;
        }
        let process = if service.pid != 0 {
            names.get(&service.pid).cloned().unwrap_or_else(|| {
                std::path::Path::new(&crate::windows::command_line_executable(&service.path))
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
        } else {
            std::path::Path::new(&crate::windows::command_line_executable(&service.path))
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_else(|| "-".into())
        };
        let state = match service.state.as_str() {
            "正在运行" => "运行中".to_owned(),
            other => other.to_owned(),
        };
        rows.push(vec![
            if process.is_empty() {
                "-".into()
            } else {
                process
            },
            service.name,
            if service.pid == 0 {
                "-".into()
            } else {
                service.pid.to_string()
            },
            state,
        ]);
    }
    let rank = |name: &str| -> usize {
        match name.trim().to_ascii_lowercase().as_str() {
            "windefend" => 0,
            "wdnissvc" => 1,
            "mdcoresvc" => 2,
            _ => usize::MAX,
        }
    };
    rows.sort_by_key(|row| rank(row.get(1).map(String::as_str).unwrap_or("")));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_service(company: &str, state: &str) -> ServiceEntry {
        ServiceEntry {
            name: "SampleService".into(),
            display_name: "Sample Service".into(),
            kind: "独立进程".into(),
            state: state.into(),
            start_type: "自动".into(),
            pid: 100,
            path: "C:\\Windows\\System32\\sample.exe".into(),
            module: "sample.exe".into(),
            company: company.into(),
            version: "1.0".into(),
            description: String::new(),
            missing: false,
            disabled: false,
            icon_path: String::new(),
        }
    }

    #[test]
    fn running_and_vendor_styles_combine() {
        let running = service_state_text(SERVICE_RUNNING);
        let third_party_running = sample_service("Intel Corporation", running);
        assert_eq!(
            service_row_class(&third_party_running),
            Some("row-yellow row-green-name")
        );
        let third_party_stopped = sample_service("Intel Corporation", "已停止");
        assert_eq!(service_row_class(&third_party_stopped), Some("row-yellow"));
        let microsoft_running = sample_service("Microsoft Corporation", running);
        assert_eq!(
            service_row_class(&microsoft_running),
            Some("row-green-name")
        );
        let microsoft_stopped = sample_service("Microsoft Corporation", "已停止");
        assert_eq!(service_row_class(&microsoft_stopped), None);
    }

    #[test]
    fn disabled_services_are_gray() {
        let list = service_rows().expect("service rows");
        let mut disabled_count = 0usize;
        for (index, row) in list.rows.iter().enumerate() {
            if row.get(4).map(String::as_str) == Some("禁用") {
                disabled_count += 1;
                assert_eq!(
                    list.row_classes.get(index).copied().flatten(),
                    Some("row-gray"),
                    "disabled service should be gray: {}",
                    row.first().map(String::as_str).unwrap_or("")
                );
            }
        }
        assert!(disabled_count > 0, "expected at least one disabled service");
    }
}
