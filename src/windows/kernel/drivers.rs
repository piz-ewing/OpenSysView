//! 驱动管理：已加载驱动列表（用户态 API）与驱动工具箱（SCM/NT/SetupAPI 原生 API）。

use crate::application::error::BackendError;
use crate::windows::process::process_details::{file_version_info, module_dos_path};
use crate::windows::system::desktop::enable_privilege;
use crate::windows::wide;
use cpui::t;
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::ptr;

use windows_sys::Wdk::System::SystemServices::{NtLoadDriver, NtUnloadDriver};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DiInstallDriverW, INSTALLFLAG_FORCE, UpdateDriverForPlugAndPlayDevicesW,
};
use windows_sys::Win32::Foundation::UNICODE_STRING;
use windows_sys::Win32::System::ProcessStatus::{
    EnumDeviceDrivers, GetDeviceDriverBaseNameW, GetDeviceDriverFileNameW,
};
use windows_sys::Win32::System::Registry::KEY_WRITE;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

pub struct DriverList {
    pub rows: Vec<Vec<String>>,
    pub row_classes: Vec<Option<&'static str>>,
}

/// 已卸载驱动的数据源，对应“已卸载驱动”页的四个缓存表。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnloadedDriverSource {
    MmUnloadedDrivers,
    PiDdbcCacheTable,
    KernelHashBucketList,
    PeProcessHashBucketList,
}

impl UnloadedDriverSource {
    pub const ALL: [Self; 4] = [
        Self::MmUnloadedDrivers,
        Self::PiDdbcCacheTable,
        Self::KernelHashBucketList,
        Self::PeProcessHashBucketList,
    ];

    pub fn from_index(index: usize) -> Self {
        Self::ALL
            .get(index)
            .copied()
            .unwrap_or(Self::MmUnloadedDrivers)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::MmUnloadedDrivers => "MmUnloadedDrivers",
            Self::PiDdbcCacheTable => "PiDDBCacheTable",
            Self::KernelHashBucketList => "g_KernelHashBucketList",
            Self::PeProcessHashBucketList => "g_PEProcessHashBucketList",
        }
    }
}

pub struct UnloadedDriverList {
    pub rows: Vec<Vec<String>>,
    pub row_classes: Vec<Option<&'static str>>,
}

pub struct DriverModule {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub path: String,
    pub company: String,
    pub version: String,
    pub description: String,
    pub existed: bool,
}

#[repr(C)]
struct RtlProcessModuleInformation {
    section: *mut c_void,
    mapped_base: *mut c_void,
    image_base: *mut c_void,
    image_size: u32,
    flags: u32,
    load_order_index: u16,
    init_order_index: u16,
    load_count: u16,
    offset_to_file_name: u16,
    full_path_name: [u8; 256],
}

fn module_sizes() -> HashMap<u64, u32> {
    const SYSTEM_MODULE_INFORMATION: u32 = 11;
    unsafe {
        let buffer = match crate::windows::kernel::nt_query::query_system_information(
            SYSTEM_MODULE_INFORMATION,
            64 * 1024,
            256 * 1024 * 1024,
        ) {
            Ok(buffer) => buffer,
            Err(_) => {
                log::warn!(
                    "NtQuerySystemInformation(SystemModuleInformation) 查询失败（模块大小不可用）"
                );
                return HashMap::new();
            }
        };
        let bytes = buffer.bytes();
        let base = bytes.as_ptr();
        let total = bytes.len();
        if total < 4 {
            return HashMap::new();
        }
        let count = ptr::read_unaligned(base.cast::<u32>()) as usize;
        let stride = size_of::<RtlProcessModuleInformation>();
        let mut sizes = HashMap::new();
        for index in 0..count.min(65536) {
            let offset = 8 + index.saturating_mul(stride);
            if offset + stride > total {
                break;
            }
            let module =
                ptr::read_unaligned(base.add(offset).cast::<RtlProcessModuleInformation>());
            sizes.insert(module.image_base as usize as u64, module.image_size);
        }
        sizes
    }
}

/// Enumerates loaded kernel modules via SystemModuleInformation (works without admin).
pub(crate) fn system_module_images() -> Vec<(String, u64, u32, String)> {
    if let Err(error) = crate::windows::system::desktop::enable_privilege("SeDebugPrivilege") {
        log::warn!("无法启用 SeDebugPrivilege：{error}");
    }
    const SYSTEM_MODULE_INFORMATION: u32 = 11;
    unsafe {
        let buffer = match crate::windows::kernel::nt_query::query_system_information(
            SYSTEM_MODULE_INFORMATION,
            64 * 1024,
            256 * 1024 * 1024,
        ) {
            Ok(buffer) => buffer,
            Err(_) => {
                log::warn!("NtQuerySystemInformation(SystemModuleInformation) 查询失败");
                return Vec::new();
            }
        };
        let bytes = buffer.bytes();
        let base = bytes.as_ptr();
        let total = bytes.len();
        if total < 4 {
            return Vec::new();
        }
        let count = ptr::read_unaligned(base.cast::<u32>()) as usize;
        let stride = size_of::<RtlProcessModuleInformation>();
        let mut modules = Vec::with_capacity(count.min(4096));
        for index in 0..count.min(65536) {
            let offset = 8 + index.saturating_mul(stride);
            if offset + stride > total {
                break;
            }
            let module =
                ptr::read_unaligned(base.add(offset).cast::<RtlProcessModuleInformation>());
            let end = module
                .full_path_name
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(module.full_path_name.len());
            let raw_path = String::from_utf8_lossy(&module.full_path_name[..end]).into_owned();
            let path = module_dos_path(&raw_path);
            let name_start = (module.offset_to_file_name as usize).min(end);
            let raw_name =
                String::from_utf8_lossy(&module.full_path_name[name_start..end]).into_owned();
            let name = if raw_name.is_empty() {
                Path::new(&path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default()
            } else {
                raw_name
            };
            modules.push((
                name,
                module.image_base as usize as u64,
                module.image_size,
                path,
            ));
        }
        modules
    }
}

fn build_driver_module(name: String, base: u64, size: u32, path: String) -> DriverModule {
    let existed = !path.is_empty() && Path::new(&path).is_file();
    let (company, version, description) = if existed {
        let info = file_version_info(&path);
        (info.company, info.version, info.description)
    } else if path.is_empty() {
        (String::new(), String::new(), String::new())
    } else {
        (
            String::new(),
            String::new(),
            t!("driver_file_missing").to_string(),
        )
    };
    DriverModule {
        name,
        base,
        size,
        path,
        company,
        version,
        description,
        existed,
    }
}

fn modules_from_system_info() -> Vec<DriverModule> {
    system_module_images()
        .into_iter()
        .map(|(name, base, size, path)| build_driver_module(name, base, size, path))
        .collect()
}

pub fn driver_modules() -> Result<Vec<DriverModule>, BackendError> {
    if let Err(error) = enable_privilege("SeDebugPrivilege") {
        log::warn!("无法启用 SeDebugPrivilege：{error}");
    }
    unsafe {
        let mut needed = 0u32;
        if EnumDeviceDrivers(ptr::null_mut(), 0, &mut needed) == 0 {
            log::warn!(
                "EnumDeviceDrivers 探测失败；改用 SystemModuleInformation 展示驱动列表（基址不可用）"
            );
            return Ok(modules_from_system_info());
        }
        let count = needed as usize / size_of::<*mut c_void>();
        if count == 0 {
            log::warn!(
                "EnumDeviceDrivers 返回 0 个驱动条目；改用 SystemModuleInformation 展示驱动列表（基址不可用）"
            );
            return Ok(modules_from_system_info());
        }
        let mut addresses = vec![ptr::null_mut::<c_void>(); count];
        if EnumDeviceDrivers(addresses.as_mut_ptr(), needed, &mut needed) == 0 {
            log::warn!(
                "EnumDeviceDrivers 查询失败；改用 SystemModuleInformation 展示驱动列表（基址不可用）"
            );
            return Ok(modules_from_system_info());
        }
        let mut system_info = SYSTEM_INFO::default();
        GetSystemInfo(&mut system_info);
        let max_app_address = system_info.lpMaximumApplicationAddress as usize;
        let sizes = module_sizes();
        let total = addresses.len();
        let mut zero_addresses = 0usize;
        let mut modules = Vec::new();
        let mut name_buffer = vec![0u16; 1024];
        let mut path_buffer = vec![0u16; 1024];
        for address in addresses {
            let address_value = address as usize;
            if address_value == 0 {
                zero_addresses += 1;
                continue;
            }
            if address_value <= max_app_address {
                continue;
            }
            let name_len = GetDeviceDriverBaseNameW(
                address,
                name_buffer.as_mut_ptr(),
                name_buffer.len() as u32,
            );
            let path_len = GetDeviceDriverFileNameW(
                address,
                path_buffer.as_mut_ptr(),
                path_buffer.len() as u32,
            );
            let mut name = if name_len > 0 {
                String::from_utf16_lossy(&name_buffer[..name_len as usize])
            } else {
                String::new()
            };
            let raw_path = if path_len > 0 {
                String::from_utf16_lossy(&path_buffer[..path_len as usize])
            } else {
                String::new()
            };
            let path = module_dos_path(&raw_path);
            if name.is_empty()
                && let Some(file_name) = Path::new(&path).file_name()
            {
                name = file_name.to_string_lossy().into_owned();
            }
            modules.push(build_driver_module(
                name,
                address_value as u64,
                sizes.get(&(address_value as u64)).copied().unwrap_or(0),
                path,
            ));
        }
        if modules.is_empty() && total > 0 {
            log::warn!(
                "EnumDeviceDrivers 返回无效内核地址；改用 SystemModuleInformation 展示驱动列表（基址不可用）"
            );
            modules = modules_from_system_info();
            if modules.is_empty() {
                log::warn!("SystemModuleInformation 未返回任何模块；驱动列表将显示为空");
            }
        } else if zero_addresses > 0 {
            log::warn!("EnumDeviceDrivers 出现零地址条目（可能权限不足），已忽略");
        }
        Ok(modules)
    }
}

pub fn loaded_drivers() -> Result<DriverList, BackendError> {
    let modules = driver_modules()?;
    let mut rows = Vec::with_capacity(modules.len());
    let mut row_classes = Vec::with_capacity(modules.len());
    for (number, module) in modules.into_iter().enumerate() {
        let class = if !module.path.is_empty() && !module.existed {
            Some("row-red")
        } else if !module.company.to_ascii_lowercase().contains("microsoft") {
            Some("row-yellow")
        } else {
            None
        };
        rows.push(vec![
            number.to_string(),
            module.name,
            format!("0x{:016X}", module.base),
            format!("0x{:X}", module.size),
            module.path,
            "-".into(),
            "-".into(),
            module.company,
            module.version,
            module.description,
        ]);
        row_classes.push(class);
    }
    Ok(DriverList { rows, row_classes })
}

fn service_name(file_path: &str, service: &str) -> Result<String, BackendError> {
    let service = service.trim();
    if !service.is_empty() {
        return Ok(service.to_owned());
    }
    let stem = Path::new(file_path.trim())
        .file_stem()
        .map(|stem| stem.to_string_lossy().trim().to_owned())
        .unwrap_or_default();
    if stem.is_empty() {
        return Err(BackendError::invalid_request("driver_service"));
    }
    Ok(stem)
}

fn registry_key(service: &str) -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\{service}")
}

fn set_value(
    key: &windows_registry::Key,
    name: &str,
    kind: u32,
    data: &[u8],
) -> Result<(), BackendError> {
    crate::windows::storage::registry_ext::set_raw_value(key, name, kind, data)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn write_driver_registry(file_path: &str, service: &str) -> Result<String, BackendError> {
    let file_path = file_path.trim();
    if file_path.is_empty() {
        return Err(BackendError::invalid_request("driver_file"));
    }
    if !Path::new(file_path).is_file() {
        return Err(BackendError::invalid_request("driver_file"));
    }
    let service = service_name(file_path, service)?;
    let key_path = registry_key(&service);
    let key = windows_registry::LOCAL_MACHINE
        .options()
        .access(KEY_WRITE)
        .create()
        .open(&key_path)
        .map_err(|error| BackendError::other(error.to_string()))?;
    let standard_path = file_path.replace('/', "\\");
    let standard_path = standard_path
        .strip_prefix(r"\\?\")
        .unwrap_or(&standard_path);
    let image_path = if standard_path.starts_with(r"\??\") {
        standard_path.to_owned()
    } else {
        format!(r"\??\{}", standard_path.trim_start_matches('\\'))
    };
    let image_data: Vec<u16> = image_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    set_value(
        &key,
        "Start",
        u32::from(windows_registry::Type::U32),
        &3u32.to_le_bytes(),
    )?;
    set_value(
        &key,
        "Type",
        u32::from(windows_registry::Type::U32),
        &1u32.to_le_bytes(),
    )?;
    set_value(
        &key,
        "ErrorControl",
        u32::from(windows_registry::Type::U32),
        &1u32.to_le_bytes(),
    )?;
    set_value(
        &key,
        "ImagePath",
        u32::from(windows_registry::Type::ExpandString),
        &image_data
            .iter()
            .flat_map(|unit| unit.to_le_bytes())
            .collect::<Vec<u8>>(),
    )?;
    Ok(service)
}

pub fn delete_driver_registry(service: &str) -> Result<(), BackendError> {
    let service = service.trim();
    if service.is_empty() {
        return Err(BackendError::invalid_request("driver_service"));
    }
    let key_path = registry_key(service);
    crate::windows::storage::registry_ext::remove_tree_if_exists(
        windows_registry::LOCAL_MACHINE,
        &key_path,
    )
    .map_err(|error| BackendError::other(error.to_string()))
}

fn driver_registry_unicode(service: &str) -> (Vec<u16>, UNICODE_STRING) {
    let path = wide(format!(
        r"\Registry\Machine\System\CurrentControlSet\Services\{service}"
    ));
    let byte_len = ((path.len().saturating_sub(1)) * size_of::<u16>()) as u16;
    let unicode = UNICODE_STRING {
        Length: byte_len,
        MaximumLength: byte_len.saturating_add(size_of::<u16>() as u16),
        Buffer: path.as_ptr() as *mut u16,
    };
    // Buffer points into `path`, which the caller keeps alive while the call runs.
    (path, unicode)
}

pub fn load_driver(service: &str) -> Result<(), BackendError> {
    let service = service.trim();
    if service.is_empty() {
        return Err(BackendError::invalid_request("driver_service"));
    }
    enable_privilege("SeLoadDriverPrivilege")
        .map_err(|error| BackendError::io("enable driver privilege", error))?;
    let (_path, unicode) = driver_registry_unicode(service);
    let status = unsafe { NtLoadDriver(&unicode) };
    if status < 0 {
        Err(BackendError::from_ntstatus("NtLoadDriver", status))
    } else {
        Ok(())
    }
}

pub fn unload_driver(service: &str) -> Result<(), BackendError> {
    let service = service.trim();
    if service.is_empty() {
        return Err(BackendError::invalid_request("driver_service"));
    }
    stop_driver_service(service)?;
    delete_driver_registry(service)
}

fn query_string(key: &windows_registry::Key, name: &str) -> Option<String> {
    key.get_string(name).ok()
}

pub fn find_service_for_driver_path(driver_path: &str) -> Result<String, BackendError> {
    let target = module_dos_path(driver_path.trim());
    if target.is_empty() {
        return Err(BackendError::invalid_request("driver_service"));
    }
    let root = windows_registry::LOCAL_MACHINE
        .open(r"SYSTEM\CurrentControlSet\Services")
        .map_err(|error| BackendError::other(error.to_string()))?;
    let mut found = None;
    let names = root
        .keys()
        .map_err(|error| BackendError::other(error.to_string()))?;
    for service in names {
        let Ok(subkey) = root.open(&service) else {
            continue;
        };
        let image = query_string(&subkey, "ImagePath").map(|value| {
            let expanded = crate::windows::expand_windows_env(&value);
            module_dos_path(&expanded)
        });
        if image
            .as_deref()
            .is_some_and(|image| image.eq_ignore_ascii_case(&target))
        {
            found = Some(service);
            break;
        }
    }
    found.ok_or_else(|| BackendError::not_found("driver_service"))
}

fn stop_driver_service(service: &str) -> Result<(), BackendError> {
    enable_privilege("SeLoadDriverPrivilege")
        .map_err(|error| BackendError::io("enable driver privilege", error))?;
    let (_path, unicode) = driver_registry_unicode(service);
    let status = unsafe { NtUnloadDriver(&unicode) };
    if status < 0 {
        Err(BackendError::from_ntstatus("NtUnloadDriver", status))
    } else {
        Ok(())
    }
}

pub fn unload_driver_by_path(path: &str) -> Result<String, BackendError> {
    let service = find_service_for_driver_path(path)?;
    stop_driver_service(&service)?;
    Ok(service)
}

pub fn delete_driver_by_path(path: &str) -> Result<String, BackendError> {
    let service = find_service_for_driver_path(path)?;
    let (_path, unicode) = driver_registry_unicode(&service);
    enable_privilege("SeLoadDriverPrivilege")
        .map_err(|error| BackendError::io("enable driver privilege", error))?;
    let status = unsafe { NtUnloadDriver(&unicode) };
    if status < 0 && status as u32 != 0xC000_0034 {
        return Err(BackendError::from_ntstatus("NtUnloadDriver", status));
    }
    delete_driver_registry(&service)?;
    Ok(service)
}

pub fn install_wdm_driver(inf_path: &str, hardware_id: &str) -> Result<bool, BackendError> {
    let inf_path = inf_path.trim();
    if inf_path.is_empty() || !Path::new(inf_path).is_file() {
        return Err(BackendError::invalid_request("driver_inf"));
    }
    let inf_wide = wide(inf_path);
    let mut reboot = 0i32;
    let ok = unsafe {
        if hardware_id.trim().is_empty() {
            DiInstallDriverW(ptr::null_mut(), inf_wide.as_ptr(), 0, &mut reboot)
        } else {
            let hardware_wide = wide(hardware_id.trim());
            UpdateDriverForPlugAndPlayDevicesW(
                ptr::null_mut(),
                hardware_wide.as_ptr(),
                inf_wide.as_ptr(),
                INSTALLFLAG_FORCE,
                &mut reboot,
            )
        }
    };
    if ok == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(reboot != 0)
    }
}

/// 构造外部安装命令：把参数中的 `{sys}` 替换为驱动路径，并在末尾追加驱动路径。
pub fn external_install_command(
    exe: &str,
    args: &str,
    driver_path: &str,
) -> Result<(String, String), BackendError> {
    let exe = exe.trim();
    if exe.is_empty() {
        return Err(BackendError::invalid_request("driver_external_exe"));
    }
    let driver_path = driver_path.trim();
    if driver_path.is_empty() {
        return Err(BackendError::invalid_request("driver_external_driver"));
    }
    let substituted = args.replace("{sys}", driver_path);
    let driver_arg = if driver_path.chars().any(char::is_whitespace)
        && !(driver_path.starts_with('"') && driver_path.ends_with('"'))
    {
        format!("\"{driver_path}\"")
    } else {
        driver_path.to_owned()
    };
    let mut command_args = substituted.trim_end().to_owned();
    if !command_args.is_empty() {
        command_args.push(' ');
    }
    command_args.push_str(&driver_arg);
    Ok((exe.to_owned(), command_args))
}

/// 执行外部安装程序：命令行为 `exe 参数(替换 {sys}) 驱动路径`。
pub fn install_external_driver(
    exe: &str,
    args: &str,
    driver_path: &str,
) -> Result<(), BackendError> {
    let (program, command_args) = external_install_command(exe, args, driver_path)?;
    crate::windows::system::desktop::spawn_process(&program, &command_args, None, false)
}
