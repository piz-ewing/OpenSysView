//! 系统检测使用的只读 Windows 信息采集。
use cpui::t;

use std::env;
use std::mem::size_of;
use std::path::PathBuf;

use windows_sys::Win32::{
    Foundation::*,
    System::{
        SystemInformation::*,
        Threading::{IsProcessorFeaturePresent, PF_VIRT_FIRMWARE_ENABLED},
    },
};
use wmi::WMIConnection;

pub fn registry_string(
    root: &'static windows_registry::Key,
    subkey: &str,
    value: &str,
) -> Option<String> {
    root.open(subkey).ok()?.get_string(value).ok()
}

pub fn registry_u32(
    root: &'static windows_registry::Key,
    subkey: &str,
    value: &str,
) -> Option<u32> {
    let value = root.open(subkey).ok()?.get_value(value).ok()?;
    if value.ty() != windows_registry::Type::U32 {
        return None;
    }
    let bytes: [u8; 4] = value.get(..4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn os_display_name(major: u32, minor: u32, build: u32, server: bool) -> String {
    if major == 10 && minor == 0 {
        if server {
            match build {
                14393 => "Windows Server 2016".into(),
                17763 | 18363 | 19041 | 19042 => "Windows Server 2019".into(),
                20348 => "Windows Server 2022".into(),
                _ => "Windows Server".into(),
            }
        } else if build >= 22000 {
            "Windows 11".into()
        } else {
            "Windows 10".into()
        }
    } else {
        match (major, minor) {
            (6, 3) if server => "Windows Server 2012 R2".into(),
            (6, 3) => "Windows 8.1".into(),
            (6, 2) if server => "Windows Server 2012".into(),
            (6, 2) => "Windows 8".into(),
            (6, 1) if server => "Windows Server 2008 R2".into(),
            (6, 1) => "Windows 7".into(),
            (6, 0) if server => "Windows Server 2008".into(),
            (6, 0) => "Windows Vista".into(),
            (5, 2) => "Windows Server 2003 / XP x64".into(),
            (5, 1) => "Windows XP".into(),
            (5, 0) => "Windows 2000".into(),
            _ => format!("Windows {major}.{minor}"),
        }
    }
}

fn release_fallback(build: u32) -> String {
    match build {
        10240 => "1507",
        10586 => "1511",
        14393 => "1607",
        15063 => "1703",
        16299 => "1709",
        17134 => "1803",
        17763 => "1809",
        18362 => "1903",
        18363 => "1909",
        19041 => "2004",
        19042 => "20H2",
        19043 => "21H1",
        19044 => "21H2",
        22000 => "21H2",
        22621 => "22H2",
        22631 => "23H2",
        26100 => "24H2",
        26200 => "25H2",
        _ => return format!("Build {build}"),
    }
    .into()
}

/// 通过 WMI 读取 DeviceGuard 运行态：`(VBS 运行中, HVCI 运行中)`。
fn device_guard_runtime() -> Option<(bool, bool)> {
    let connection =
        match WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\DeviceGuard") {
            Ok(connection) => connection,
            Err(error) => {
                log::warn!(
                    "无法连接 WMI DeviceGuard 命名空间：{error}；VBS/HVCI 将回退到注册表配置"
                );
                return None;
            }
        };
    let rows: Vec<crate::windows::kernel::wmi_models::DeviceGuardRuntime> = match connection.raw_query(
        "SELECT VirtualizationBasedSecurityStatus, SecurityServicesRunning FROM Win32_DeviceGuard",
    ) {
        Ok(rows) => rows,
        Err(error) => {
            log::warn!(
                "WMI Win32_DeviceGuard 查询失败：{error}；VBS/HVCI 将回退到注册表配置"
            );
            return None;
        }
    };
    let row = rows.first()?;
    let vbs = row.virtualization_based_security_status == Some(2);
    let hvci = row
        .security_services_running
        .as_ref()
        .is_some_and(|services| services.contains(2));
    Some((vbs, hvci))
}

fn boot_info() -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut firmware = 0;
    if unsafe { GetFirmwareType(&mut firmware) } != 0 {
        if firmware == FirmwareTypeUefi {
            parts.push("UEFI".into());
        } else if firmware == FirmwareTypeBios {
            parts.push("BIOS".into());
        }
    }
    let secure_boot = registry_u32(
        windows_registry::LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    .unwrap_or(0);
    if secure_boot != 0 {
        parts.push("SecureBoot".into());
    }
    // VBS/HVCI 以 WMI 运行态为准；WMI 不可用时回退到注册表配置，避免整项丢失。
    let (vbs, hvci) = device_guard_runtime().unwrap_or_else(|| {
        let vbs = registry_u32(
            windows_registry::LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
            "EnableVirtualizationBasedSecurity",
        )
        .unwrap_or(0);
        let hvci = registry_u32(
            windows_registry::LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity",
            "Enabled",
        )
        .unwrap_or(0);
        (vbs != 0, hvci != 0)
    });
    if vbs {
        parts.push("VBS".into());
    }
    if hvci {
        parts.push("HVCI".into());
    }
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join(" & ")
    }
}

pub fn system_info() -> Vec<(String, String)> {
    const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let mut rows = Vec::new();
    let version = windows_version::OsVersion::current();
    let major = version.major;
    let minor = version.minor;
    let build = version.build;
    let revision = windows_version::revision();
    let server = windows_version::is_server();
    let build_display = if build == 0 {
        "-".into()
    } else if revision != 0 {
        format!("{build}.{revision}")
    } else {
        build.to_string()
    };
    let display = registry_string(
        windows_registry::LOCAL_MACHINE,
        CURRENT_VERSION,
        "DisplayVersion",
    )
    .unwrap_or_else(|| release_fallback(build));
    rows.push((
        t!("os").to_string(),
        os_display_name(major, minor, build, server),
    ));
    rows.push((t!("major_version").to_string(), major.to_string()));
    rows.push((t!("minor_version").to_string(), minor.to_string()));
    rows.push((t!("release_number").to_string(), display));
    rows.push((t!("build_2").to_string(), build_display));

    let minor_pack = registry_u32(
        windows_registry::LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Windows",
        "CSDVersion",
    )
    .map(|csd| csd & 0xFF)
    .unwrap_or(0);
    rows.push((
        t!("major_service_pack").to_string(),
        version.pack.to_string(),
    ));
    rows.push((t!("minor_service_pack").to_string(), minor_pack.to_string()));

    let mut system = SYSTEM_INFO::default();
    unsafe {
        GetSystemInfo(&mut system);
    }
    rows.push((
        t!("r3_address_range").to_string(),
        format!(
            "0x{:X} - 0x{:X}",
            system.lpMinimumApplicationAddress as usize,
            system.lpMaximumApplicationAddress as usize
        ),
    ));
    let r0_start = crate::windows::memory::memory::kernel_space_start(
        system.lpMaximumApplicationAddress as usize as u64,
    );
    rows.push((
        t!("r0_address_range").to_string(),
        format!("0x{r0_start:X} - 0x{:X}", u64::MAX),
    ));
    rows.push((
        t!("page_size").to_string(),
        format!("{} KB", system.dwPageSize / 1024),
    ));

    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    let physical_memory = if unsafe { GlobalMemoryStatusEx(&mut memory) } != 0 {
        format!("{} GB", memory.ullTotalPhys / (1024 * 1024 * 1024))
    } else {
        "-".into()
    };
    rows.push((t!("physical_memory").to_string(), physical_memory));
    rows.push((
        t!("cpu_cores").to_string(),
        system.dwNumberOfProcessors.to_string(),
    ));
    let system_root = env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    rows.push((t!("system_root").to_string(), system_root));

    let uptime_ms = unsafe { GetTickCount64() };
    let mut now = FILETIME::default();
    unsafe {
        GetSystemTimeAsFileTime(&mut now);
    }
    let boot_ticks = super::super::filetime_ticks(now).saturating_sub(uptime_ms * 10_000);
    let uptime_seconds = uptime_ms / 1000;
    rows.push((
        t!("start_time").to_string(),
        format!(
            "{} ({}Day/{}Hour/{}Min)",
            crate::windows::format_local_filetime_dash(boot_ticks),
            uptime_seconds / 86400,
            (uptime_seconds % 86400) / 3600,
            (uptime_seconds % 3600) / 60
        ),
    ));
    rows.push((t!("boot_info").to_string(), boot_info()));
    let vt_enabled = unsafe { IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) } != 0;
    rows.push((
        t!("hvm").to_string(),
        if vt_enabled {
            "VT Enabled"
        } else {
            "VT Disabled"
        }
        .into(),
    ));
    rows.extend(crate::windows::network::network::adapter_addresses());
    rows
}

pub fn memory_info() -> Vec<(String, String)> {
    let mut memory = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    if unsafe { GlobalMemoryStatusEx(&mut memory) } == 0 {
        return Vec::new();
    }
    let bytes = |value: u64| format!("{} {}", value, t!("bytes").to_string());
    vec![
        (
            t!("physical_memory_total").to_string(),
            bytes(memory.ullTotalPhys),
        ),
        (
            t!("physical_memory_available").to_string(),
            bytes(memory.ullAvailPhys),
        ),
        (
            t!("commit_total").to_string(),
            bytes(memory.ullTotalPageFile),
        ),
        (
            t!("commit_available").to_string(),
            bytes(memory.ullAvailPageFile),
        ),
        (
            t!("virtual_memory_total").to_string(),
            bytes(memory.ullTotalVirtual),
        ),
        (
            t!("virtual_memory_available").to_string(),
            bytes(memory.ullAvailVirtual),
        ),
        (
            t!("memory_usage").to_string(),
            format!("{}%", memory.dwMemoryLoad),
        ),
    ]
}

pub fn hosts_path() -> PathBuf {
    let root = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    root.join("System32")
        .join("drivers")
        .join("etc")
        .join("hosts")
}

pub fn is_hosts_backup_file_name(name: &str) -> bool {
    let Some(render) = name.strip_prefix("hosts.") else {
        return false;
    };
    let Some(stamp) = render.strip_suffix(".bak") else {
        return false;
    };
    !stamp.is_empty()
        && stamp.len() <= 32
        && stamp
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'-')
}

pub fn hosts_backup_file_names() -> Vec<String> {
    let hosts = hosts_path();
    let Some(dir) = hosts.parent() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| is_hosts_backup_file_name(name))
        .collect();
    names.sort();
    names
}

pub fn kernel_status() -> Vec<(String, String)> {
    let mut system = SYSTEM_INFO::default();
    unsafe {
        GetSystemInfo(&mut system);
    }
    let processors = registry_u32(
        windows_registry::LOCAL_MACHINE,
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "~MHz",
    )
    .unwrap_or(0);
    vec![
        (
            t!("architecture").to_string(),
            format!("{:?}", unsafe {
                system.Anonymous.Anonymous.wProcessorArchitecture
            }),
        ),
        (
            t!("processor_count").to_string(),
            system.dwNumberOfProcessors.to_string(),
        ),
        (
            t!("page_size").to_string(),
            format!("{} {}", system.dwPageSize, t!("bytes").to_string()),
        ),
        (
            t!("allocation_granularity").to_string(),
            format!(
                "{} {}",
                system.dwAllocationGranularity,
                t!("bytes").to_string()
            ),
        ),
        (
            t!("processor_identifier").to_string(),
            format!("0x{:X}", system.dwProcessorType),
        ),
        (
            t!("processor_frequency").to_string(),
            format!("{processors} MHz"),
        ),
        (
            t!("user_address_space").to_string(),
            format!(
                "0x{:X} - 0x{:X}",
                system.lpMinimumApplicationAddress as usize,
                system.lpMaximumApplicationAddress as usize
            ),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_backup_names_accept_timestamped_bak_files_only() {
        assert!(is_hosts_backup_file_name("hosts.20261231-120000.bak"));
        for name in [
            "hosts",
            "hosts.bak",
            "hosts..bak",
            "hosts.20261231-120000.bak.tmp",
            "hosts.abc.bak",
            "hosts.2026/1231.bak",
        ] {
            assert!(
                !is_hosts_backup_file_name(name),
                "unexpected backup match: {name}"
            );
        }
    }
}
