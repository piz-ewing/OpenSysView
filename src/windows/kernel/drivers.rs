//! 驱动管理：已加载驱动列表（用户态 API）与驱动工具箱（SCM/NT/SetupAPI 原生 API）。

use crate::application::error::BackendError;
use crate::windows::process::process_details::{file_version_info, module_dos_path};
use crate::windows::system::desktop::enable_privilege;
use crate::windows::wide;
use cpui::t;
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Wdk::System::SystemServices::{NtLoadDriver, NtUnloadDriver};
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    DiInstallDriverW, INSTALLFLAG_FORCE, UpdateDriverForPlugAndPlayDevicesW,
};
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
    LocalFree, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::Cryptography::{
    BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_SHARE_NONE, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
};
use windows_sys::Win32::System::ProcessStatus::{
    EnumDeviceDrivers, GetDeviceDriverBaseNameW, GetDeviceDriverFileNameW,
};
use windows_sys::Win32::System::Registry::KEY_WRITE;
use windows_sys::Win32::System::SystemInformation::{
    GetSystemDirectoryW, GetSystemInfo, SYSTEM_INFO,
};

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

    pub fn protocol_id(self) -> u32 {
        match self {
            Self::MmUnloadedDrivers => opensysview_proto::unloaded_source::MM_UNLOADED_DRIVERS,
            Self::PiDdbcCacheTable => opensysview_proto::unloaded_source::PI_DDB_CACHE_TABLE,
            Self::KernelHashBucketList => {
                opensysview_proto::unloaded_source::KERNEL_HASH_BUCKET_LIST
            }
            Self::PeProcessHashBucketList => {
                opensysview_proto::unloaded_source::PE_PROCESS_HASH_BUCKET_LIST
            }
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

/// Windows 服务名必须保持可安全用于 SCM 注册表路径与批处理引用的字符集。
pub fn is_valid_driver_service_name(service: &str) -> bool {
    let len = service.len();
    (1..=64).contains(&len)
        && service != "."
        && service != ".."
        && service
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

fn validate_service_name(service: &str) -> Result<&str, BackendError> {
    let service = service.trim();
    if !is_valid_driver_service_name(service) {
        return Err(BackendError::invalid_request("driver_service"));
    }
    Ok(service)
}

fn service_name(file_path: &str, service: &str) -> Result<String, BackendError> {
    let service = service.trim();
    if !service.is_empty() {
        return validate_service_name(service).map(str::to_owned);
    }
    let stem = Path::new(file_path.trim())
        .file_stem()
        .map(|stem| stem.to_string_lossy().trim().to_owned())
        .unwrap_or_default();
    validate_service_name(&stem).map(str::to_owned)
}

pub fn resolve_service_name(driver_path: &str, service: &str) -> Result<String, BackendError> {
    service_name(driver_path, service)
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
    let service = validate_service_name(service)?;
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
    const STATUS_IMAGE_ALREADY_LOADED: i32 = 0xC000_010E_u32 as i32;
    const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035_u32 as i32;
    let service = validate_service_name(service)?;
    enable_privilege("SeLoadDriverPrivilege")
        .map_err(|error| BackendError::io("enable driver privilege", error))?;
    let (_path, unicode) = driver_registry_unicode(service);
    let status = unsafe { NtLoadDriver(&unicode) };
    if status >= 0 {
        return Ok(());
    }
    if matches!(
        status,
        STATUS_IMAGE_ALREADY_LOADED | STATUS_OBJECT_NAME_COLLISION
    ) {
        let unload_status = unsafe { NtUnloadDriver(&unicode) };
        if unload_status >= 0 {
            let retry = unsafe { NtLoadDriver(&unicode) };
            if retry >= 0 {
                return Ok(());
            }
            return Err(BackendError::from_ntstatus("NtLoadDriver", retry));
        }
        log::warn!(
            "Failed to unload previous OpenSysView driver before reload: NTSTATUS {unload_status:#010x}"
        );
    }
    Err(BackendError::from_ntstatus("NtLoadDriver", status))
}

pub fn unload_driver(service: &str) -> Result<(), BackendError> {
    let service = validate_service_name(service)?;
    stop_driver_service_allow_missing(service)?;
    delete_driver_registry(service)
}

/// 命令行卸载脚本执行后复核服务状态，并清掉可能残留的服务注册表项。
pub fn ensure_driver_service_removed(service: &str) -> Result<(), BackendError> {
    const SERVICE_STOPPED: u32 = 1;
    let service = validate_service_name(service)?;
    match crate::windows::security::services::service_status(service)? {
        None => {}
        Some((SERVICE_STOPPED, _)) => {
            crate::windows::security::services::delete_service(service).map_err(|error| {
                BackendError::Other(format!("delete driver service `{service}` failed: {error}"))
            })?;
            for _ in 0..20 {
                if crate::windows::security::services::service_status(service)?.is_none() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            if crate::windows::security::services::service_status(service)?.is_some() {
                return Err(BackendError::Other(format!(
                    "driver service `{service}` is still registered and marked for deletion"
                )));
            }
        }
        Some((state, _)) => {
            return Err(BackendError::Other(format!(
                "driver service `{service}` is still active (state {state})"
            )));
        }
    }
    delete_driver_registry(service)
}

fn stop_driver_service_allow_missing(service: &str) -> Result<(), BackendError> {
    const STATUS_OBJECT_NAME_NOT_FOUND: i32 = 0xC000_0034_u32 as i32;
    let service = validate_service_name(service)?;
    enable_privilege("SeLoadDriverPrivilege")
        .map_err(|error| BackendError::io("enable driver privilege", error))?;
    let (_path, unicode) = driver_registry_unicode(service);
    let status = unsafe { NtUnloadDriver(&unicode) };
    if status < 0 && status != STATUS_OBJECT_NAME_NOT_FOUND {
        Err(BackendError::from_ntstatus("NtUnloadDriver", status))
    } else {
        Ok(())
    }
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
        if !is_valid_driver_service_name(&service) {
            continue;
        }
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

pub fn unload_driver_by_path(path: &str) -> Result<String, BackendError> {
    let service = find_service_for_driver_path(path)?;
    stop_driver_service_allow_missing(&service)?;
    delete_driver_registry(&service)?;
    Ok(service)
}

pub fn delete_driver_by_path(path: &str) -> Result<String, BackendError> {
    let service = find_service_for_driver_path(path)?;
    stop_driver_service_allow_missing(&service)?;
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

fn render_placeholder(script: &str, placeholder: &str, env_name: &str) -> String {
    let env_ref = format!("%{env_name}%");
    let mut output = String::with_capacity(script.len() + 16);
    let mut rest = script;
    while let Some(index) = rest.find(placeholder) {
        output.push_str(&rest[..index]);
        let after = &rest[index + placeholder.len()..];
        if output.ends_with('"') || after.starts_with('"') {
            output.push_str(&env_ref);
        } else {
            output.push('"');
            output.push_str(&env_ref);
            output.push('"');
        }
        rest = after;
    }
    output.push_str(rest);
    output
}

fn render_driver_command(script: &str) -> String {
    let script = render_placeholder(script, "{name}", "OSV_DRIVER_SERVICE");
    render_placeholder(&script, "{sys}", "OSV_DRIVER_PATH")
}

fn validate_driver_command_script(script: &str) -> Result<(), BackendError> {
    const MAX_DRIVER_COMMAND_SCRIPT_BYTES: usize = 16 * 1024;
    let script = script.trim();
    if script.is_empty() || script.len() > MAX_DRIVER_COMMAND_SCRIPT_BYTES {
        return Err(BackendError::invalid_request("driver_command_script"));
    }
    if script
        .bytes()
        .any(|byte| byte == 0 || (byte < 0x20 && !matches!(byte, b'\r' | b'\n' | b'\t')))
    {
        return Err(BackendError::invalid_request("driver_command_script"));
    }
    Ok(())
}

fn system32_directory() -> String {
    let mut capacity = 260u32;
    loop {
        let mut buffer = vec![0u16; capacity as usize + 1];
        let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), capacity) };
        if length == 0 {
            return r"C:\Windows\System32".to_owned();
        }
        if length >= capacity {
            capacity = length.saturating_add(1);
            continue;
        }
        buffer.truncate(length as usize);
        return String::from_utf16_lossy(&buffer);
    }
}

struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }
}

const RESTRICTED_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

fn restricted_security_descriptor() -> Result<OwnedSecurityDescriptor, BackendError> {
    let sddl = wide(RESTRICTED_SDDL);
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
        return Err(BackendError::io(
            "build driver command security descriptor",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(OwnedSecurityDescriptor(descriptor))
}

fn apply_restricted_dacl(
    wide_path: &[u16],
    descriptor: &OwnedSecurityDescriptor,
) -> Result<(), BackendError> {
    let mut present = 0;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut defaulted = 0;
    let ok = unsafe {
        GetSecurityDescriptorDacl(
            descriptor.0,
            &mut present,
            &mut dacl,
            &mut defaulted,
        )
    };
    if ok == 0 || present == 0 || dacl.is_null() {
        return Err(BackendError::io(
            "read driver command security descriptor",
            std::io::Error::last_os_error(),
        ));
    }
    let error = unsafe {
        SetNamedSecurityInfoW(
            wide_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if error != 0 {
        return Err(BackendError::io(
            "apply driver command directory ACL",
            std::io::Error::from_raw_os_error(error as i32),
        ));
    }
    Ok(())
}

fn verify_and_harden_directory(
    wide_path: &[u16],
    attributes: u32,
    descriptor: &OwnedSecurityDescriptor,
) -> Result<(), BackendError> {
    if attributes == INVALID_FILE_ATTRIBUTES {
        return Err(BackendError::Other(
            "driver command directory disappeared during validation".into(),
        ));
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(BackendError::Other(
            "driver command directory must not be a reparse point".into(),
        ));
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(BackendError::Other(
            "driver command directory path is not a directory".into(),
        ));
    }
    apply_restricted_dacl(wide_path, descriptor)
}

fn ensure_restricted_directory(
    path: &Path,
    descriptor: &OwnedSecurityDescriptor,
) -> Result<(), BackendError> {
    let wide_path = wide(path.as_os_str());
    let attributes = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
    if attributes != INVALID_FILE_ATTRIBUTES {
        return verify_and_harden_directory(&wide_path, attributes, descriptor);
    }
    let security_attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let ok = unsafe { CreateDirectoryW(wide_path.as_ptr(), &security_attributes) };
    if ok == 0 {
        let error = unsafe { GetLastError() };
        if error == ERROR_ALREADY_EXISTS {
            let attributes = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
            return verify_and_harden_directory(&wide_path, attributes, descriptor);
        }
        return Err(BackendError::io(
            "create driver command directory",
            std::io::Error::from_raw_os_error(error as i32),
        ));
    }
    let attributes = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
    verify_and_harden_directory(&wide_path, attributes, descriptor)
}

fn ensure_driver_command_directory() -> Result<PathBuf, BackendError> {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let program_data_wide = wide(program_data.as_os_str());
    let attributes = unsafe { GetFileAttributesW(program_data_wide.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES
        || attributes & FILE_ATTRIBUTE_DIRECTORY == 0
        || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err(BackendError::Other(
            "ProgramData directory is missing or is a reparse point".into(),
        ));
    }
    let descriptor = restricted_security_descriptor()?;
    let base = program_data.join("OpenSysView");
    ensure_restricted_directory(&base, &descriptor)?;
    let commands = base.join("driver-commands");
    ensure_restricted_directory(&commands, &descriptor)?;
    Ok(commands)
}

fn random_command_file_name() -> Result<String, BackendError> {
    let mut random = [0u8; 16];
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            random.as_mut_ptr(),
            random.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status < 0 {
        return Err(BackendError::Other(format!(
            "BCryptGenRandom failed while naming driver command script: NTSTATUS 0x{status:08X}"
        )));
    }
    Ok(format!("opensysview-driver-command-{}.cmd", hex::encode(random)))
}

fn create_restricted_command_file(
    directory: &Path,
    bytes: &[u8],
) -> Result<PathBuf, BackendError> {
    use std::io::Write;
    use std::os::windows::io::FromRawHandle;

    let descriptor = restricted_security_descriptor()?;
    let security_attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    for _ in 0..16 {
        let path = directory.join(random_command_file_name()?);
        let wide_path = wide(path.as_os_str());
        let handle = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                GENERIC_WRITE,
                FILE_SHARE_NONE,
                &security_attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let error = unsafe { GetLastError() };
            if error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS {
                continue;
            }
            return Err(BackendError::io(
                "create driver command script",
                std::io::Error::from_raw_os_error(error as i32),
            ));
        }
        let mut file = unsafe { std::fs::File::from_raw_handle(handle) };
        if let Err(error) = file.write_all(bytes) {
            drop(file);
            let _ = std::fs::remove_file(&path);
            return Err(BackendError::io("write driver command script", error));
        }
        drop(file);
        let attributes = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
        if attributes == INVALID_FILE_ATTRIBUTES
            || attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || attributes & FILE_ATTRIBUTE_DIRECTORY != 0
        {
            let _ = std::fs::remove_file(&path);
            return Err(BackendError::Other(
                "driver command script failed post-create validation".into(),
            ));
        }
        return Ok(path);
    }
    Err(BackendError::Other(
        "could not allocate a unique driver command script name".into(),
    ))
}

fn execute_driver_command_script(
    script_path: &Path,
    service: &str,
    driver_path: &str,
) -> Result<std::process::Output, BackendError> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let system32 = system32_directory();
    let cmd_exe = PathBuf::from(&system32).join("cmd.exe");
    std::process::Command::new(&cmd_exe)
        .args(["/D", "/Q", "/C"])
        .arg(script_path)
        .env("OSV_DRIVER_SERVICE", service)
        .env("OSV_DRIVER_PATH", driver_path)
        .env("OSV_SYSTEM32", &system32)
        .env("COMSPEC", &cmd_exe)
        .stdin(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|error| BackendError::io("run driver command", error))
}

fn decode_driver_command_output(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        return text.to_owned();
    }
    use windows_sys::Win32::Globalization::{GetOEMCP, MultiByteToWideChar};
    if bytes.is_empty() {
        return String::new();
    }
    let codepage = unsafe { GetOEMCP() };
    let length = bytes.len().min(i32::MAX as usize) as i32;
    unsafe {
        let needed = MultiByteToWideChar(codepage, 0, bytes.as_ptr(), length, ptr::null_mut(), 0);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            length,
            wide.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        wide.truncate(written as usize);
        String::from_utf16_lossy(&wide)
    }
}

fn encode_driver_command(script: &str) -> Result<Vec<u8>, BackendError> {
    use windows_sys::Win32::Globalization::{GetOEMCP, WideCharToMultiByte};
    let normalized = script
        .replace("\r\n", "\n")
        .replace('\r', "\n")
        .replace('\n', "\r\n");
    let wide: Vec<u16> = normalized.encode_utf16().collect();
    if wide.is_empty() {
        return Ok(Vec::new());
    }
    let codepage = unsafe { GetOEMCP() };
    let length = wide.len().min(i32::MAX as usize) as i32;
    unsafe {
        let needed = WideCharToMultiByte(
            codepage,
            0,
            wide.as_ptr(),
            length,
            ptr::null_mut(),
            0,
            ptr::null(),
            ptr::null_mut(),
        );
        if needed <= 0 {
            return Err(BackendError::io(
                "encode driver command",
                std::io::Error::last_os_error(),
            ));
        }
        let mut output = vec![0u8; needed as usize];
        let written = WideCharToMultiByte(
            codepage,
            0,
            wide.as_ptr(),
            length,
            output.as_mut_ptr(),
            needed,
            ptr::null(),
            ptr::null_mut(),
        );
        if written <= 0 {
            return Err(BackendError::io(
                "encode driver command",
                std::io::Error::last_os_error(),
            ));
        }
        output.truncate(written as usize);
        Ok(output)
    }
}

fn run_driver_command_with_factory<F>(
    script: &str,
    service: &str,
    driver_path: &str,
    create_script: F,
) -> Result<(), BackendError>
where
    F: FnOnce(&[u8]) -> Result<PathBuf, BackendError>,
{
    let script = script.trim();
    validate_driver_command_script(script)?;
    let driver_path = driver_path.trim();
    if driver_path.is_empty()
        || driver_path
            .chars()
            .any(|ch| matches!(ch, '\0' | '\r' | '\n' | '"'))
    {
        return Err(BackendError::invalid_request("driver_file"));
    }
    let service = service_name(driver_path, service)?;
    let rendered = render_driver_command(script);
    let bytes = encode_driver_command(&rendered)?;
    let path = create_script(&bytes)?;
    let output = execute_driver_command_script(&path, &service, driver_path);
    let _ = std::fs::remove_file(&path);
    let output = output?;
    let stdout = decode_driver_command_output(&output.stdout);
    let stderr = decode_driver_command_output(&output.stderr);
    let detail = [stdout.trim(), stderr.trim()]
        .into_iter()
        .filter(|text| !text.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        let detail = if detail.is_empty() {
            String::new()
        } else {
            format!(": {detail}")
        };
        return Err(BackendError::Other(format!(
            "driver command exited with code {code}{detail}"
        )));
    }
    if !detail.is_empty() {
        log::info!("Driver command output: {detail}");
    }
    Ok(())
}

/// 执行命令行加载/卸载脚本；`{name}` 为服务名，`{sys}` 为驱动路径。
///
/// 默认配置的 `command_load_script` 为空，非空脚本视为用户显式 opt-in。
/// 服务名与脚本内容先经严格校验，脚本写入 ProgramData 下仅管理员/SYSTEM
/// 可访问的目录（随机名、CREATE_NEW、拒绝重解析点），执行后立即删除。
pub fn run_driver_command(
    script: &str,
    service: &str,
    driver_path: &str,
) -> Result<(), BackendError> {
    run_driver_command_with_factory(script, service, driver_path, |bytes| {
        let directory = ensure_driver_command_directory()?;
        create_restricted_command_file(&directory, bytes)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unloaded_driver_sources_map_to_protocol_ids() {
        assert_eq!(
            UnloadedDriverSource::MmUnloadedDrivers.protocol_id(),
            opensysview_proto::unloaded_source::MM_UNLOADED_DRIVERS
        );
        assert_eq!(
            UnloadedDriverSource::PiDdbcCacheTable.protocol_id(),
            opensysview_proto::unloaded_source::PI_DDB_CACHE_TABLE
        );
        assert_eq!(
            UnloadedDriverSource::KernelHashBucketList.protocol_id(),
            opensysview_proto::unloaded_source::KERNEL_HASH_BUCKET_LIST
        );
        assert_eq!(
            UnloadedDriverSource::PeProcessHashBucketList.protocol_id(),
            opensysview_proto::unloaded_source::PE_PROCESS_HASH_BUCKET_LIST
        );
        for (index, source) in UnloadedDriverSource::ALL.iter().enumerate() {
            assert_eq!(UnloadedDriverSource::from_index(index), *source);
            assert_eq!(source.protocol_id(), index as u32);
        }
    }
}

#[cfg(test)]
mod command_tests {
    use super::{
        ensure_driver_command_directory, is_valid_driver_service_name, render_driver_command,
        resolve_service_name, run_driver_command_with_factory,
        validate_driver_command_script,
    };
    use std::cell::Cell;
    use std::rc::Rc;

    #[test]
    fn command_script_substitutes_service_and_driver_path() {
        let directory = std::env::temp_dir().join(format!(
            "opensysview-driver-command-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let driver = directory.join("sample driver.sys");
        std::fs::write(&driver, b"x").unwrap();
        let script = "@echo off\nif not \"{name}\"==\"OpenSysViewTest\" exit /b 7\nif not exist \"{sys}\" exit /b 8\n";
        let mut script_path = None;
        run_driver_command_with_factory(
            script,
            "OpenSysViewTest",
            driver.to_string_lossy().as_ref(),
            |bytes| {
                let path = directory.join("rendered-script.cmd");
                std::fs::write(&path, bytes)
                    .map_err(|error| crate::application::error::BackendError::io("test", error))?;
                script_path = Some(path.clone());
                Ok(path)
            },
        )
        .expect("command should resolve placeholders");
        assert!(
            script_path.is_some_and(|path| !path.exists()),
            "temporary command script must be cleaned up"
        );
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn service_names_and_scripts_are_strictly_validated() {
        assert!(is_valid_driver_service_name("OpenSysView"));
        assert!(is_valid_driver_service_name("My.Service-1_2"));
        for bad in [
            "",
            ".",
            "..",
            "bad name",
            "bad&calc",
            "bad|calc",
            "bad\"calc",
            "bad\nname",
            &"a".repeat(65),
        ] {
            assert!(!is_valid_driver_service_name(bad), "accepted {bad:?}");
            if !bad.is_empty() {
                assert!(resolve_service_name(r"C:\x\OpenSysView.sys", bad).is_err());
            }
        }
        assert_eq!(
            resolve_service_name(r"C:\x\OpenSysView.sys", "  My.Service-1_2  ").unwrap(),
            "My.Service-1_2"
        );

        assert_eq!(
            render_driver_command("sc create {name} binPath= \"{sys}\""),
            "sc create \"%OSV_DRIVER_SERVICE%\" binPath= \"%OSV_DRIVER_PATH%\""
        );
        assert_eq!(
            render_driver_command("echo \"{name}\""),
            "echo \"%OSV_DRIVER_SERVICE%\""
        );

        let called = Rc::new(Cell::new(false));
        let probe = Rc::clone(&called);
        let result = run_driver_command_with_factory(
            "",
            "OpenSysView",
            r"C:\x\OpenSysView.sys",
            |_| {
                probe.set(true);
                Err(crate::application::error::BackendError::Other(
                    "unexpected".into(),
                ))
            },
        );
        assert!(result.is_err());
        assert!(!called.get(), "invalid script must be rejected before execution");
        assert!(validate_driver_command_script("").is_err());
        assert!(validate_driver_command_script("echo {name}").is_ok());
        assert!(validate_driver_command_script("x\0y").is_err());
        assert!(validate_driver_command_script(&"a".repeat(17 * 1024)).is_err());
    }

    #[test]
    #[ignore = "requires elevated Administrator to create the ProgramData command directory"]
    fn driver_command_directory_is_restricted_and_not_reparse_point() {
        let directory = ensure_driver_command_directory().expect("restricted directory");
        assert!(directory.starts_with(
            std::env::var_os("ProgramData")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"))
        ));
        assert!(directory.is_dir());
    }
}
