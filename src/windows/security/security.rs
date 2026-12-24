//! 安全管理：杀软枚举、Windows 更新暂停、Defender 排除项、Hyper-V / VBS 信息。

use crate::application::error::BackendError;
use crate::data::TreeNode;
use crate::domain::process_details::ProcessDetailsScope;
use crate::windows::{filetime_ticks, wide};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::Storage::FileSystem::{
    FileTimeToLocalFileTime, GetDriveTypeW, LocalFileTimeToFileTime,
};
use windows_sys::Win32::System::Registry::{KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD};
use windows_sys::Win32::System::Services::{
    SERVICE_PAUSED, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_STOPPED,
};
use windows_sys::Win32::System::SystemInformation::GetLocalTime;
use windows_sys::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, GetActiveProcessorCount, IsProcessorFeaturePresent, PF_NX_ENABLED,
};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToFileTime};
use wmi::{Variant, WMIConnection};

fn variant_u64(value: Option<&Variant>) -> Option<u64> {
    match value? {
        Variant::I1(v) => u64::try_from(*v).ok(),
        Variant::I2(v) => u64::try_from(*v).ok(),
        Variant::I4(v) => u64::try_from(*v).ok(),
        Variant::I8(v) => u64::try_from(*v).ok(),
        Variant::UI1(v) => Some(u64::from(*v)),
        Variant::UI2(v) => Some(u64::from(*v)),
        Variant::UI4(v) => Some(u64::from(*v)),
        Variant::UI8(v) => Some(*v),
        _ => None,
    }
}

pub fn antivirus_products() -> Result<Vec<Vec<String>>, BackendError> {
    let connection =
        WMIConnection::with_namespace_path("ROOT\\SecurityCenter2").map_err(|error| {
            BackendError::other(format!("WMI SecurityCenter2 unavailable: {error}"))
        })?;
    let rows: Vec<crate::windows::kernel::wmi_models::AntiVirusProduct> = connection
        .raw_query("SELECT * FROM AntiVirusProduct")
        .map_err(|error| {
            BackendError::other(format!("WMI AntiVirusProduct query failed: {error}"))
        })?;
    let mut result = Vec::new();
    for row in rows {
        let name = row.display_name;
        if name.trim().is_empty() {
            continue;
        }
        let state = row.product_state;
        // WSC productState（24 位）: 高字节为 provider，中间字节低 4 位为
        // WSC_SECURITY_PRODUCT_STATE (0=关闭/禁用, 1=启用, 2=暂停, 3=过期)，
        // 低字节 0x10 位表示病毒库需要更新。
        let scanner_state = ((state >> 8) & 0x0F) as u8;
        let signature_outdated = state & 0x10 != 0;
        let status = match scanner_state {
            0 => "已禁用".to_owned(),
            1 => "已启用".to_owned(),
            2 => "已暂停".to_owned(),
            3 => "已过期".to_owned(),
            other => format!("未知 (0x{other:X})"),
        };
        let definitions = if signature_outdated {
            "需要更新".to_owned()
        } else {
            "已是最新".to_owned()
        };
        let timestamp = row.timestamp;
        let path = row.path_to_signed_product_exe;
        let guid = row.instance_guid;
        result.push(vec![
            name,
            status,
            definitions,
            format!("0x{state:06X}"),
            if timestamp.trim().is_empty() {
                "-".into()
            } else {
                timestamp
            },
            if path.trim().is_empty() {
                "-".into()
            } else {
                path
            },
            if guid.trim().is_empty() {
                "-".into()
            } else {
                guid
            },
        ]);
    }
    Ok(result)
}

pub fn is_microsoft_defender_product(name: &str, path: &str) -> bool {
    let name = name.trim().to_ascii_lowercase();
    let path = path.trim().to_ascii_lowercase();
    name.contains("windows defender")
        || name.contains("microsoft defender")
        || path.starts_with("windowsdefender://")
}

fn defender_protection_status(connection: &WMIConnection) -> Option<(bool, bool)> {
    let rows: Vec<crate::windows::kernel::wmi_models::MpComputerStatus> = connection
        .raw_query("SELECT RealTimeProtectionEnabled, IsTamperProtected FROM MSFT_MpComputerStatus")
        .ok()?;
    let row = rows.first()?;
    let enabled = row.real_time_protection_enabled.as_ref()?.as_bool();
    let tamper = row
        .is_tamper_protected
        .as_ref()
        .is_some_and(|value| value.as_bool());
    Some((enabled, tamper))
}

fn defender_preference_realtime_enabled(connection: &WMIConnection) -> Option<bool> {
    let rows: Vec<crate::windows::kernel::wmi_models::MpPreferenceRealtime> = connection
        .raw_query("SELECT DisableRealtimeMonitoring FROM MSFT_MpPreference")
        .ok()?;
    let row = rows.first()?;
    row.disable_realtime_monitoring
        .as_ref()
        .map(|disabled| !disabled.as_bool())
}

/// Toggle Microsoft Defender real-time protection through the Defender WMI provider.
/// 修改后必须回读真实保护状态；篡改防护等策略可能会让 Set 返回成功但实际不生效。
pub fn set_defender_realtime_protection(enabled: bool) -> Result<(), BackendError> {
    let connection = WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender")
        .map_err(|error| {
            BackendError::other(format!("WMI Defender provider unavailable: {error}"))
        })?;
    let class = connection
        .get_object("MSFT_MpPreference")
        .map_err(|error| BackendError::other(format!("MSFT_MpPreference unavailable: {error}")))?;
    let method = class
        .get_method("Set")
        .map_err(|error| {
            BackendError::other(format!("MSFT_MpPreference::Set unavailable: {error}"))
        })?
        .ok_or_else(|| BackendError::other("MSFT_MpPreference::Set not found"))?;
    let params = method.spawn_instance().map_err(|error| {
        BackendError::other(format!(
            "MSFT_MpPreference::Set parameters unavailable: {error}"
        ))
    })?;
    params
        .put_property("DisableRealtimeMonitoring", Variant::Bool(!enabled))
        .map_err(|error| {
            BackendError::other(format!(
                "MSFT_MpPreference::Set DisableRealtimeMonitoring failed: {error}"
            ))
        })?;
    let output = connection
        .exec_method("MSFT_MpPreference", "Set", Some(&params))
        .map_err(|error| BackendError::other(format!("MSFT_MpPreference::Set failed: {error}")))?;
    if let Some(output) = output
        && let Ok(result) = output.get_property("ReturnValue")
        && let Some(code) = variant_u64(Some(&result))
        && code != 0
    {
        return Err(BackendError::other(format!(
            "MSFT_MpPreference::Set returned {code}"
        )));
    }
    for attempt in 0..5 {
        if let Some((actual, _)) = defender_protection_status(&connection)
            && actual == enabled
        {
            return Ok(());
        }
        if let Some(actual) = defender_preference_realtime_enabled(&connection)
            && actual == enabled
        {
            return Ok(());
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(120));
        }
    }
    let status = defender_protection_status(&connection);
    let actual = status
        .map(|(enabled, _)| enabled)
        .or_else(|| defender_preference_realtime_enabled(&connection));
    let tamper = status.map(|(_, tamper)| tamper).unwrap_or(false);
    if tamper {
        return Err(BackendError::other(
            "Defender 实时保护状态未改变：篡改防护已开启，需先在 Windows 安全中心关闭篡改防护",
        ));
    }
    match actual {
        Some(current) => Err(BackendError::other(format!(
            "Defender 实时保护状态未改变：当前仍为{}",
            if current { "启用" } else { "禁用" }
        ))),
        None => Err(BackendError::other("无法确认 Defender 实时保护状态")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DefenderAction {
    Realtime(bool),
    TempDisable,
    TempEnable,
    PermanentDisable,
    Restore,
}

impl DefenderAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::Realtime(true) => "enable Defender real-time protection",
            Self::Realtime(false) => "disable Defender real-time protection",
            Self::TempDisable => "temporarily disable Defender",
            Self::TempEnable => "re-enable Defender",
            Self::PermanentDisable => "permanently disable Defender",
            Self::Restore => "restore Defender settings",
        }
    }

    pub fn run(self) -> Result<(), BackendError> {
        match self {
            Self::Realtime(enabled) => set_defender_realtime_protection(enabled),
            Self::TempDisable => defender_temporarily_disable(),
            Self::TempEnable => defender_temporarily_enable(),
            Self::PermanentDisable => defender_permanently_disable(),
            Self::Restore => defender_restore_permanent(),
        }
    }
}

const UPDATE_SETTINGS_KEY: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
const UPDATE_PAUSE_VALUES: &[&str] = &[
    "PauseUpdatesStartTime",
    "PauseUpdatesExpiryTime",
    "PauseFeatureUpdatesStartTime",
    "PauseFeatureUpdatesEndTime",
    "PauseQualityUpdatesStartTime",
    "PauseQualityUpdatesEndTime",
];

fn open_hklm(subkey: &str, access: u32) -> Result<windows_registry::Key, BackendError> {
    crate::windows::storage::registry_ext::open_key(
        windows_registry::LOCAL_MACHINE,
        subkey,
        access,
        crate::windows::storage::registry_ext::VIEW_64,
    )
    .map_err(|error| BackendError::other(error.to_string()))
}

fn query_sz(key: &windows_registry::Key, name: &str) -> Option<String> {
    key.get_string(name).ok()
}

fn set_sz(key: &windows_registry::Key, name: &str, value: &str) -> Result<(), BackendError> {
    key.set_string(name, value)
        .map_err(|error| BackendError::other(error.to_string()))
}

fn delete_value(key: &windows_registry::Key, name: &str) -> Result<(), BackendError> {
    crate::windows::storage::registry_ext::remove_value_if_exists(key, name)
        .map_err(|error| BackendError::other(error.to_string()))
}

fn parse_system_time_digits(text: &str) -> Option<SYSTEMTIME> {
    let digits: String = text.chars().filter(|ch| ch.is_ascii_digit()).collect();
    if digits.len() < 14 {
        return None;
    }
    Some(SYSTEMTIME {
        wYear: digits[0..4].parse().ok()?,
        wMonth: digits[4..6].parse().ok()?,
        wDayOfWeek: 0,
        wDay: digits[6..8].parse().ok()?,
        wHour: digits[8..10].parse().ok()?,
        wMinute: digits[10..12].parse().ok()?,
        wSecond: digits[12..14].parse().ok()?,
        wMilliseconds: 0,
    })
}

fn parse_iso_epoch(text: &str) -> Option<i64> {
    let system_time = parse_system_time_digits(text)?;
    let mut file_time = FILETIME::default();
    if unsafe { SystemTimeToFileTime(&system_time, &mut file_time) } == 0 {
        return None;
    }
    Some(
        (filetime_ticks(file_time) / 10_000_000) as i64
            - crate::domain::time::UNIX_EPOCH_TICKS as i64,
    )
}

fn format_system_time_display(time: &SYSTEMTIME) -> String {
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
    )
}

fn local_now_system_time() -> SYSTEMTIME {
    let mut time = SYSTEMTIME::default();
    unsafe { GetLocalTime(&mut time) };
    time
}

fn is_leap_year(year: u16) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn add_years(mut time: SYSTEMTIME, years: u16) -> SYSTEMTIME {
    time.wYear = time.wYear.saturating_add(years);
    if time.wMonth == 2 && time.wDay == 29 && !is_leap_year(time.wYear) {
        time.wDay = 28;
    }
    time
}

pub fn default_update_pause_end_local() -> String {
    let time = add_years(local_now_system_time(), 100);
    format_system_time_display(&time)
}

fn local_display_from_stored(text: &str) -> String {
    let Some(system_time) = parse_system_time_digits(text) else {
        return text.to_owned();
    };
    let mut file_time = FILETIME::default();
    if unsafe { SystemTimeToFileTime(&system_time, &mut file_time) } == 0 {
        return text.to_owned();
    }
    let mut local_file_time = FILETIME::default();
    if unsafe { FileTimeToLocalFileTime(&file_time, &mut local_file_time) } == 0 {
        return text.to_owned();
    }
    let mut local_time = SYSTEMTIME::default();
    if unsafe { FileTimeToSystemTime(&local_file_time, &mut local_time) } == 0 {
        return text.to_owned();
    }
    format_system_time_display(&local_time)
}

fn iso_from_local_text(text: &str) -> Result<String, BackendError> {
    let Some(local_time) = parse_system_time_digits(text) else {
        return Err(BackendError::invalid_request("time"));
    };
    let mut local_file_time = FILETIME::default();
    if unsafe { SystemTimeToFileTime(&local_time, &mut local_file_time) } == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    let mut utc_file_time = FILETIME::default();
    if unsafe { LocalFileTimeToFileTime(&local_file_time, &mut utc_file_time) } == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    let mut utc_time = SYSTEMTIME::default();
    if unsafe { FileTimeToSystemTime(&utc_file_time, &mut utc_time) } == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    Ok(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        utc_time.wYear,
        utc_time.wMonth,
        utc_time.wDay,
        utc_time.wHour,
        utc_time.wMinute,
        utc_time.wSecond
    ))
}

fn is_paused(start: &Option<String>, end: &Option<String>) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if let Some(end) = end.as_deref().and_then(parse_iso_epoch) {
        return end > now;
    }
    if let Some(start) = start.as_deref().and_then(parse_iso_epoch) {
        return start > now.saturating_sub(86_400);
    }
    false
}

fn set_dword(key: &windows_registry::Key, name: &str, value: u32) -> Result<(), BackendError> {
    key.set_u32(name, value)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn update_pause_rows() -> Result<Vec<Vec<String>>, BackendError> {
    // 键不存在时视为未设置暂停，而不是读取失败。
    let key = match open_hklm(UPDATE_SETTINGS_KEY, KEY_QUERY_VALUE) {
        Ok(key) => Some(key),
        Err(error) => {
            log::warn!("无法打开 Windows Update 设置键：{error}；暂停状态将显示为未暂停");
            None
        }
    };
    let (regular_start, regular_end) = match &key {
        Some(key) => (
            query_sz(key, "PauseUpdatesStartTime"),
            query_sz(key, "PauseUpdatesExpiryTime"),
        ),
        None => (None, None),
    };
    let (feature_start, feature_end, quality_start, quality_end) = match &key {
        Some(key) => (
            query_sz(key, "PauseFeatureUpdatesStartTime"),
            query_sz(key, "PauseFeatureUpdatesEndTime"),
            query_sz(key, "PauseQualityUpdatesStartTime"),
            query_sz(key, "PauseQualityUpdatesEndTime"),
        ),
        None => (None, None, None, None),
    };
    drop(key);
    let row = |label: &str, start: Option<String>, end: Option<String>| {
        let paused = is_paused(&start, &end);
        let start_text = start
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(local_display_from_stored)
            .unwrap_or_else(|| "-".to_owned());
        let end_text = end
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .map(local_display_from_stored)
            .unwrap_or_else(|| "-".to_owned());
        vec![
            label.to_owned(),
            if paused { "已暂停" } else { "未暂停" }.to_owned(),
            start_text,
            end_text,
        ]
    };
    Ok(vec![
        row("常规更新", regular_start, regular_end),
        row("功能更新", feature_start, feature_end),
        row("质量更新", quality_start, quality_end),
    ])
}

pub fn set_update_pause(
    enabled: bool,
    start_input: &str,
    end_input: &str,
) -> Result<(), BackendError> {
    let key = open_hklm(UPDATE_SETTINGS_KEY, KEY_SET_VALUE | KEY_QUERY_VALUE)?;
    let result = (|| {
        if enabled {
            let start_local = if start_input.trim().is_empty() || start_input.trim() == "-" {
                format_system_time_display(&local_now_system_time())
            } else {
                start_input.trim().to_owned()
            };
            let end_local = if end_input.trim().is_empty() || end_input.trim() == "-" {
                default_update_pause_end_local()
            } else {
                end_input.trim().to_owned()
            };
            let start = iso_from_local_text(&start_local)?;
            let end = iso_from_local_text(&end_local)?;
            let start_epoch = parse_iso_epoch(&start)
                .ok_or_else(|| BackendError::invalid_request("pause_start_time"))?;
            let end_epoch = parse_iso_epoch(&end)
                .ok_or_else(|| BackendError::invalid_request("pause_end_time"))?;
            if end_epoch <= start_epoch {
                return Err(BackendError::out_of_range("pause_end_time"));
            }
            set_sz(&key, "PauseUpdatesStartTime", &start)?;
            set_sz(&key, "PauseUpdatesExpiryTime", &end)?;
            set_sz(&key, "PauseFeatureUpdatesStartTime", &start)?;
            set_sz(&key, "PauseFeatureUpdatesEndTime", &end)?;
            set_sz(&key, "PauseQualityUpdatesStartTime", &start)?;
            set_sz(&key, "PauseQualityUpdatesEndTime", &end)?;
            let days = ((end_epoch - start_epoch + 86_399) / 86_400).max(1) as u32;
            set_dword(&key, "FlightSettingsMaxPauseDays", days)?;
            Ok(())
        } else {
            for name in UPDATE_PAUSE_VALUES {
                delete_value(&key, name)?;
            }
            delete_value(&key, "FlightSettingsMaxPauseDays")?;
            Ok(())
        }
    })();
    result
}

fn defender_mp_connection() -> Result<WMIConnection, BackendError> {
    WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender")
        .map_err(|error| BackendError::other(format!("WMI Defender provider unavailable: {error}")))
}

pub fn defender_exclusions() -> Result<Vec<Vec<String>>, BackendError> {
    let connection = defender_mp_connection()?;
    let rows: Vec<crate::windows::kernel::wmi_models::MpPreferenceExclusions> = connection
        .raw_query("SELECT ExclusionPath FROM MSFT_MpPreference")
        .map_err(|error| {
            BackendError::other(format!("WMI MSFT_MpPreference query failed: {error}"))
        })?;
    let mut paths = Vec::new();
    for row in rows {
        if let Some(values) = row.exclusion_path {
            for text in values.into_values() {
                if !text.trim().is_empty() {
                    paths.push(text);
                }
            }
        }
    }
    paths.sort_by_cached_key(|path| path.to_lowercase());
    paths.dedup_by(|left, right| left.eq_ignore_ascii_case(right));
    Ok(paths.into_iter().map(|path| vec![path]).collect())
}

fn invoke_defender_exclusion_method(method: &str, path: &str) -> Result<(), BackendError> {
    let connection = defender_mp_connection()?;
    let class = connection
        .get_object("MSFT_MpPreference")
        .map_err(|error| BackendError::other(format!("MSFT_MpPreference unavailable: {error}")))?;
    let signature = class
        .get_method(method)
        .map_err(|error| {
            BackendError::other(format!("MSFT_MpPreference::{method} unavailable: {error}"))
        })?
        .ok_or_else(|| BackendError::other(format!("MSFT_MpPreference::{method} not found")))?;
    let params = signature.spawn_instance().map_err(|error| {
        BackendError::other(format!(
            "MSFT_MpPreference::{method} parameters unavailable: {error}"
        ))
    })?;
    params
        .put_property(
            "ExclusionPath",
            Variant::Array(vec![Variant::String(path.to_owned())]),
        )
        .map_err(|error| {
            BackendError::other(format!(
                "MSFT_MpPreference::{method} ExclusionPath failed: {error}"
            ))
        })?;
    let output = connection
        .exec_method("MSFT_MpPreference", method, Some(&params))
        .map_err(|error| {
            BackendError::other(format!("MSFT_MpPreference::{method} failed: {error}"))
        })?;
    if let Some(output) = output
        && let Ok(result) = output.get_property("ReturnValue")
        && let Some(code) = variant_u64(Some(&result))
        && code != 0
    {
        return Err(BackendError::other(format!(
            "MSFT_MpPreference::{method} returned {code}"
        )));
    }
    Ok(())
}

pub fn add_defender_exclusion(path: &str) -> Result<(), BackendError> {
    let path = path.trim();
    if path.is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    invoke_defender_exclusion_method("Add", path)
}

pub fn remove_defender_exclusion(path: &str) -> Result<(), BackendError> {
    let path = path.trim();
    if path.is_empty() {
        return Err(BackendError::invalid_request("path"));
    }
    invoke_defender_exclusion_method("Remove", path)
}

fn open_hklm_optional(
    subkey: &str,
    access: u32,
) -> Result<Option<windows_registry::Key>, BackendError> {
    crate::windows::storage::registry_ext::open_key_optional(
        windows_registry::LOCAL_MACHINE,
        subkey,
        access,
        crate::windows::storage::registry_ext::VIEW_64,
    )
    .map_err(|error| BackendError::other(error.to_string()))
}

fn create_hklm_key(subkey: &str) -> Result<windows_registry::Key, BackendError> {
    crate::windows::storage::registry_ext::create_key(
        windows_registry::LOCAL_MACHINE,
        subkey,
        KEY_SET_VALUE | KEY_QUERY_VALUE,
        crate::windows::storage::registry_ext::VIEW_64,
    )
    .map_err(|error| BackendError::other(error.to_string()))
}

fn query_raw_value(
    key: &windows_registry::Key,
    name: &str,
) -> Result<Option<(u32, Vec<u8>)>, BackendError> {
    let value = crate::windows::storage::registry_ext::get_raw_value(key, name)
        .map_err(|error| BackendError::other(error.to_string()))?;
    Ok(value.filter(|(_, data)| !data.is_empty()))
}

fn write_raw_value(
    key: &windows_registry::Key,
    name: &str,
    kind: u32,
    data: &[u8],
) -> Result<(), BackendError> {
    crate::windows::storage::registry_ext::set_raw_value(key, name, kind, data)
        .map_err(|error| BackendError::other(error.to_string()))
}

const DEFENDER_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows Defender";
const DEFENDER_POLICY_VALUES: &[(&str, &str, u32)] = &[
    ("", "DisableAntiSpyware", 1),
    ("", "DisableCloudProtection", 1),
    ("", "DisableQuickScan", 1),
    ("Real-Time Protection", "DisableOnAccessProtection", 1),
    ("Real-Time Protection", "DisableBehaviorMonitoring", 1),
    ("Real-Time Protection", "DisableScanOnRealtimeEnable", 1),
    ("Real-Time Protection", "DisableIOAVProtection", 1),
    ("Real-Time Protection", "DisableRealtimeMonitoring", 1),
    ("Spynet", "DisableBlockAtFirstSeen", 1),
    ("Spynet", "SubmitSamplesConsent", 2),
];

#[derive(Clone, Serialize, Deserialize)]
struct SavedPolicyValue {
    subkey: String,
    name: String,
    present: bool,
    kind: u32,
    data: Vec<u8>,
}

#[derive(Clone, Serialize, Deserialize)]
struct DefenderPolicyBackup {
    time: String,
    values: Vec<SavedPolicyValue>,
}

fn defender_backup_path() -> PathBuf {
    crate::services::config::config_path().with_file_name("defender_policy_backup.json")
}

pub fn defender_policy_backup_exists() -> bool {
    defender_backup_path().is_file()
}

pub fn defender_policy_backup_summary() -> Option<(usize, String)> {
    let data = fs::read_to_string(defender_backup_path()).ok()?;
    let backup: DefenderPolicyBackup = serde_json::from_str(&data).ok()?;
    if backup.values.is_empty() {
        return None;
    }
    Some((backup.values.len(), backup.time))
}

fn backup_defender_policy() -> Result<(), BackendError> {
    let mut values = Vec::with_capacity(DEFENDER_POLICY_VALUES.len());
    for (subkey, name, _) in DEFENDER_POLICY_VALUES {
        let full = if subkey.is_empty() {
            DEFENDER_POLICY_KEY.to_owned()
        } else {
            format!("{DEFENDER_POLICY_KEY}\\{subkey}")
        };
        let raw = match open_hklm_optional(&full, KEY_QUERY_VALUE)? {
            Some(key) => query_raw_value(&key, name)?,
            None => None,
        };
        let saved = match raw {
            Some((kind, data)) => SavedPolicyValue {
                subkey: (*subkey).to_owned(),
                name: (*name).to_owned(),
                present: true,
                kind,
                data,
            },
            None => SavedPolicyValue {
                subkey: (*subkey).to_owned(),
                name: (*name).to_owned(),
                present: false,
                kind: REG_DWORD,
                data: Vec::new(),
            },
        };
        values.push(saved);
    }
    let backup = DefenderPolicyBackup {
        time: format_system_time_display(&local_now_system_time()),
        values,
    };
    let path = defender_backup_path();
    let json = serde_json::to_vec_pretty(&backup)
        .map_err(|error| BackendError::Parse(error.to_string()))?;
    crate::services::atomic_file::atomic_write(&path, &json)
        .map_err(|error| BackendError::io("write defender backup", error))
}

fn write_defender_policy_disable() -> Result<(), BackendError> {
    for (subkey, name, value) in DEFENDER_POLICY_VALUES {
        let full = if subkey.is_empty() {
            DEFENDER_POLICY_KEY.to_owned()
        } else {
            format!("{DEFENDER_POLICY_KEY}\\{subkey}")
        };
        let key = create_hklm_key(&full)?;
        set_dword(&key, name, *value)?;
    }
    Ok(())
}

fn restore_defender_policy_values() -> Result<(), BackendError> {
    let path = defender_backup_path();
    let data = fs::read_to_string(&path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            BackendError::other("backup is empty")
        } else {
            BackendError::other(error.to_string())
        }
    })?;
    let backup: DefenderPolicyBackup =
        serde_json::from_str(&data).map_err(|error| BackendError::Parse(error.to_string()))?;
    if backup.values.is_empty() {
        return Err(BackendError::other("backup is empty"));
    }
    for entry in &backup.values {
        let full = if entry.subkey.is_empty() {
            DEFENDER_POLICY_KEY.to_owned()
        } else {
            format!("{DEFENDER_POLICY_KEY}\\{}", entry.subkey)
        };
        if entry.present {
            let key = create_hklm_key(&full)?;
            write_raw_value(&key, &entry.name, entry.kind, &entry.data)?;
        } else if let Some(key) = open_hklm_optional(&full, KEY_SET_VALUE)? {
            delete_value(&key, &entry.name)?;
        }
    }
    let _ = fs::remove_file(path);
    Ok(())
}

fn set_defender_block_rules(enabled: bool) -> Result<(), BackendError> {
    crate::windows::kernel::driver_control::call_driver(|driver| {
        driver.set_defender_block_rules(enabled)
    })
    .map_err(|error| BackendError::other(error.to_string()))
}

pub fn defender_temporarily_disable() -> Result<(), BackendError> {
    set_defender_block_rules(true).map_err(|error| {
        BackendError::other(format!(
            "Failed to enable Defender process blocking: {error}"
        ))
    })?;
    let snapshot = crate::windows::process::process::snapshot_processes()
        .map_err(|error| BackendError::other(format!("Failed to snapshot processes: {error}")))?;
    let targets = ["msmpeng.exe", "nissrv.exe", "mpdefendercoreservice.exe"];
    let mut errors = Vec::new();
    for (pid, _, name) in snapshot {
        let lower = name.to_ascii_lowercase();
        if !targets.contains(&lower.as_str()) {
            continue;
        }
        if let Err(error) = crate::windows::process::process_ops::terminate_process(pid) {
            errors.push(format!("{name} ({pid}): {error}"));
        }
    }
    if !errors.is_empty() {
        log::warn!("无法终止部分 Defender 进程：{}", errors.join("; "));
    }
    Ok(())
}

pub fn defender_temporarily_enable() -> Result<(), BackendError> {
    set_defender_block_rules(false).map_err(|error| {
        BackendError::other(format!(
            "Failed to remove Defender process blocking: {error}"
        ))
    })?;
    let mut errors = Vec::new();
    for service in ["WinDefend", "WdNisSvc", "MDCoreSvc"] {
        match crate::windows::security::services::service_status(service) {
            Ok(Some((SERVICE_RUNNING, _))) => {}
            Ok(Some(_)) => {
                if let Err(error) = crate::windows::security::services::start_service(service) {
                    errors.push(format!("{service}: {error}"));
                }
            }
            Ok(None) => {}
            Err(error) => errors.push(format!("{service}: {error}")),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(BackendError::other(format!(
            "Some Defender services could not be started: {}",
            errors.join("; ")
        )))
    }
}

pub fn defender_permanently_disable() -> Result<(), BackendError> {
    defender_temporarily_disable()?;
    if let Err(error) = backup_defender_policy() {
        if let Err(rollback_error) = defender_temporarily_enable() {
            log::warn!("恢复 Defender 服务失败：{rollback_error}");
        }
        return Err(BackendError::other(format!(
            "Failed to save the original Defender policy values: {error}"
        )));
    }
    if let Err(error) = write_defender_policy_disable() {
        if let Err(rollback_error) = restore_defender_policy_values() {
            log::warn!("恢复 Defender 原策略失败：{rollback_error}");
        }
        if let Err(rollback_error) = defender_temporarily_enable() {
            log::warn!("恢复 Defender 服务失败：{rollback_error}");
        }
        return Err(BackendError::other(format!(
            "Failed to write the Defender policy values: {error}"
        )));
    }
    Ok(())
}

pub fn defender_restore_permanent() -> Result<(), BackendError> {
    restore_defender_policy_values()?;
    defender_temporarily_enable()?;
    Ok(())
}

pub fn fixed_drive_roots() -> Vec<String> {
    let mut drives = Vec::new();
    for row in crate::windows::storage::storage::list_drives() {
        let Some(root) = row.into_iter().next() else {
            continue;
        };
        let wide_root = wide(&root);
        const DRIVE_FIXED_TYPE: u32 = 3;
        if unsafe { GetDriveTypeW(wide_root.as_ptr()) } == DRIVE_FIXED_TYPE {
            drives.push(root);
        }
    }
    drives
}

pub struct HyperVData {
    pub info: Vec<TreeNode>,
    pub hyper: Vec<TreeNode>,
    pub security: Vec<TreeNode>,
    pub processes: Vec<Vec<String>>,
    pub summary: String,
}

#[derive(Default)]
struct HypervisorCpuid {
    present: bool,
    vendor: String,
    max_leaf: u32,
    interface_signature: String,
    leaf_features: [u32; 4],
}

fn cpuid_regs(leaf: u32) -> [u32; 4] {
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::__cpuid;
        let result = __cpuid(leaf);
        [result.eax, result.ebx, result.ecx, result.edx]
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = leaf;
        [0, 0, 0, 0]
    }
}

fn cpuid_text(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes)
        .trim_matches('\0')
        .trim()
        .to_owned();
    if text.chars().all(|ch| ch.is_ascii_graphic() || ch == ' ') {
        text
    } else {
        String::new()
    }
}

fn cpuid_hypervisor_info() -> HypervisorCpuid {
    let mut info = HypervisorCpuid::default();
    #[cfg(target_arch = "x86_64")]
    {
        let basic = cpuid_regs(0);
        if basic[0] >= 1 {
            let leaf1 = cpuid_regs(1);
            info.present = leaf1[2] & (1 << 31) != 0;
        }
        if info.present {
            let leaf0 = cpuid_regs(0x4000_0000);
            info.max_leaf = leaf0[0];
            let mut vendor = [0u8; 12];
            vendor[0..4].copy_from_slice(&leaf0[1].to_le_bytes());
            vendor[4..8].copy_from_slice(&leaf0[2].to_le_bytes());
            vendor[8..12].copy_from_slice(&leaf0[3].to_le_bytes());
            info.vendor = cpuid_text(&vendor);
            if info.max_leaf >= 0x4000_0001 {
                let interface = cpuid_regs(0x4000_0001);
                info.interface_signature = cpuid_text(&interface[0].to_le_bytes());
            }
            if info.max_leaf >= 0x4000_0003 {
                info.leaf_features = cpuid_regs(0x4000_0003);
            }
        }
    }
    info
}

const HYPERV_COMPONENTS: [(&str, &str); 9] = [
    ("vmms", "Hyper-V Virtual Machine Management"),
    ("vmcompute", "Hyper-V Host Compute Service"),
    ("HvHost", "Hyper-V Host Service"),
    ("hns", "Host Network Service"),
    ("LxssManager", "Windows Subsystem for Linux Manager"),
    ("vmicvss", "Hyper-V Volume Shadow Copy integration service"),
    ("vmicshutdown", "Hyper-V Guest Shutdown integration service"),
    ("vmicheartbeat", "Hyper-V Heartbeat integration service"),
    (
        "vmickvpexchange",
        "Hyper-V Data Exchange integration service",
    ),
];

fn hv_leaf(id: &str, cells: Vec<String>) -> TreeNode {
    TreeNode {
        id: Some(id.to_owned()),
        cells,
        ..Default::default()
    }
}

fn hv_group(id: &str, cells: Vec<String>, children: Vec<TreeNode>) -> TreeNode {
    TreeNode {
        id: Some(id.to_owned()),
        cells,
        children: Some(children),
        ..Default::default()
    }
}

fn service_state_label(state: u32) -> String {
    match state {
        SERVICE_RUNNING => "Running".into(),
        SERVICE_STOPPED => "Stopped".into(),
        SERVICE_START_PENDING => "Starting".into(),
        SERVICE_STOP_PENDING => "Stopping".into(),
        SERVICE_PAUSED => "Paused".into(),
        other => format!("State {other}"),
    }
}

const HYPERV_PROCESS_RULES: &[(&str, &str)] = &[
    ("secure system", "Virtualization-based security"),
    ("lsaiso.exe", "Virtualization-based security"),
    ("lsalso.exe", "Virtualization-based security"),
    ("vmms.exe", "Hyper-V Virtual Machine Management"),
    ("vmwp.exe", "Virtual Machine Worker Process"),
    ("vmcompute.exe", "Hyper-V Host Compute Service"),
    ("vmconnect.exe", "Virtual Machine Connection"),
    ("vmmem", "Virtual Machine Memory"),
    ("vmmemwsl", "WSL Virtual Machine Memory"),
    ("vmmemcm", "Virtual Machine Memory"),
    ("hns.exe", "Host Network Service"),
    ("wslservice.exe", "Windows Subsystem for Linux Service"),
    ("wslhost.exe", "Windows Subsystem for Linux Host"),
    ("vmsp.exe", "Virtual Machine Security Process"),
    ("hcsdiag.exe", "Host Compute Service Diagnostics"),
];

fn hypercall_interface_tree(cpuid: &HypervisorCpuid) -> Vec<TreeNode> {
    let signature = if cpuid.present && !cpuid.interface_signature.is_empty() {
        cpuid.interface_signature.as_str()
    } else {
        "-"
    };
    let interface_available = cpuid.present && signature != "-";
    let msr_available = cpuid.present && (cpuid.leaf_features[0] & (1 << 5)) != 0;
    let mut nodes = vec![
        hv_leaf(
            "hvh.0",
            vec![
                "Hypercall Mechanism".into(),
                String::new(),
                "Available".into(),
                "Read-only description of the hypercall interface advertised by CPUID; no hypercalls or MSR reads are executed".into(),
            ],
        ),
        hv_leaf(
            "hvh.1",
            vec![
                "Microsoft Hyper-V interface".into(),
                if interface_available { signature.to_owned() } else { "-".into() },
                if interface_available { "Available".into() } else { "Unavailable".into() },
                "The Hv#1 interface exposes Microsoft Hyper-V compatible hypercall and synthetic interrupt interfaces".into(),
            ],
        ),
        hv_leaf(
            "hvh.2",
            vec![
                "Hypercall MSRs".into(),
                "CPUID.40000003:EAX[5]".into(),
                if msr_available { "Available".into() } else { "Unavailable".into() },
                "Indicates access to the guest OS ID and hypercall page MSRs".into(),
            ],
        ),
        hv_leaf(
            "hvh.3",
            vec![
                "Synthetic MSR interface".into(),
                String::new(),
                if cpuid.present { "Available".into() } else { "Unavailable".into() },
                "Documented Hyper-V synthetic register identifiers; values are not read from user mode".into(),
            ],
        ),
    ];
    for (id, name, address, description) in [
        (
            "hvh.4",
            "HV_X64_MSR_GUEST_OS_ID",
            "0x40000000",
            "Guest operating system identity",
        ),
        (
            "hvh.5",
            "HV_X64_MSR_HYPERCALL",
            "0x40000001",
            "Hypercall page configuration",
        ),
        (
            "hvh.6",
            "HV_X64_MSR_VP_INDEX",
            "0x40000002",
            "Virtual processor index",
        ),
        (
            "hvh.7",
            "HV_X64_MSR_RESET",
            "0x40000003",
            "Virtual system reset",
        ),
        (
            "hvh.8",
            "HV_X64_MSR_VP_RUNTIME",
            "0x40000010",
            "Virtual processor run time",
        ),
        (
            "hvh.9",
            "HV_X64_MSR_TIME_REF_COUNT",
            "0x40000020",
            "Partition reference counter",
        ),
        (
            "hvh.10",
            "HV_X64_MSR_REFERENCE_TSC",
            "0x40000021",
            "Reference TSC page",
        ),
        (
            "hvh.11",
            "HV_X64_MSR_TSC_FREQUENCY",
            "0x40000022",
            "TSC frequency",
        ),
        (
            "hvh.12",
            "HV_X64_MSR_APIC_FREQUENCY",
            "0x40000023",
            "Local APIC frequency",
        ),
        (
            "hvh.13",
            "HV_X64_MSR_EOI",
            "0x40000070",
            "Synthetic interrupt end-of-interrupt",
        ),
        (
            "hvh.14",
            "HV_X64_MSR_ICR",
            "0x40000071",
            "Synthetic interrupt command register",
        ),
        (
            "hvh.15",
            "HV_X64_MSR_TPR",
            "0x40000072",
            "Synthetic task priority register",
        ),
        (
            "hvh.16",
            "HV_X64_MSR_VP_ASSIST_PAGE",
            "0x40000073",
            "Virtual processor assist page",
        ),
    ] {
        nodes.push(hv_leaf(
            id,
            vec![
                name.into(),
                address.into(),
                "Defined".into(),
                description.into(),
            ],
        ));
    }
    let mut leaves = Vec::new();
    if cpuid.present {
        for offset in 0..=cpuid.max_leaf.saturating_sub(0x4000_0000) {
            let leaf = 0x4000_0000 + offset;
            let regs = cpuid_regs(leaf);
            leaves.push(hv_leaf(
                &format!("hvh.leaf{offset}"),
                vec![
                    "CPUID Leaf".into(),
                    format!("0x{leaf:08X}"),
                    "Available".into(),
                    format!(
                        "EAX=0x{:08X}, EBX=0x{:08X}, ECX=0x{:08X}, EDX=0x{:08X}",
                        regs[0], regs[1], regs[2], regs[3]
                    ),
                ],
            ));
        }
    }
    nodes.push(hv_group(
        "hvh.leaves",
        vec![
            "Hypervisor CPUID Leaves".into(),
            String::new(),
            if cpuid.present {
                "Available".into()
            } else {
                "Unavailable".into()
            },
            "Raw register values reported by the hypervisor".into(),
        ],
        leaves,
    ));
    nodes
}

fn hyperv_security_tree(cpuid: &HypervisorCpuid) -> Vec<TreeNode> {
    let configured = |text: bool| {
        if text {
            "Enabled (configured)".to_owned()
        } else {
            "Disabled / not configured".to_owned()
        }
    };
    let secure_boot = crate::windows::kernel::system::registry_u32(
        windows_registry::LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    )
    .unwrap_or(0)
        != 0;
    let dep = unsafe { IsProcessorFeaturePresent(PF_NX_ENABLED) } != 0;
    let mut vbs_enabled = false;
    let mut credential_guard = false;
    let mut hvci = false;
    let mut secure_launch = false;
    match WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\DeviceGuard") {
        Ok(connection) => {
            let rows: Result<Vec<crate::windows::kernel::wmi_models::DeviceGuardConfig>, _> =
                connection.raw_query(
                    "SELECT VirtualizationBasedSecurityStatus, SecurityServicesConfigured, SecurityServicesRunning FROM Win32_DeviceGuard",
                );
            match rows {
                Ok(rows) => {
                    if let Some(row) = rows.first() {
                        vbs_enabled = row.virtualization_based_security_status.unwrap_or(0) != 0;
                        let active = |id: u32| {
                            row.security_services_running
                                .as_ref()
                                .is_some_and(|list| list.contains(id))
                                || row
                                    .security_services_configured
                                    .as_ref()
                                    .is_some_and(|list| list.contains(id))
                        };
                        credential_guard = active(1);
                        hvci = active(2);
                        secure_launch = active(3);
                    }
                }
                Err(error) => log::warn!("WMI Win32_DeviceGuard 查询失败：{error}"),
            }
        }
        Err(error) => log::warn!("WMI DeviceGuard 命名空间不可用：{error}"),
    }
    vec![hv_group(
        "hvs.root",
        vec![
            "Virtualization Security".into(),
            String::new(),
            "Firmware, VBS, code integrity, and isolation configuration".into(),
        ],
        vec![
            hv_leaf(
                "hvs.1",
                vec![
                    "Hypervisor runtime".into(),
                    if cpuid.present {
                        "Running".into()
                    } else {
                        "Stopped".into()
                    },
                    "Determined from the architectural CPUID hypervisor-present bit".into(),
                ],
            ),
            hv_leaf(
                "hvs.2",
                vec![
                    "Virtualization-based security".into(),
                    configured(vbs_enabled),
                    "Windows VBS policy configuration".into(),
                ],
            ),
            hv_leaf(
                "hvs.3",
                vec![
                    "Hypervisor-enforced code integrity".into(),
                    configured(hvci),
                    "Memory integrity / HVCI policy configuration".into(),
                ],
            ),
            hv_leaf(
                "hvs.4",
                vec![
                    "Credential Guard".into(),
                    configured(credential_guard),
                    "Credential isolation policy configuration".into(),
                ],
            ),
            hv_leaf(
                "hvs.5",
                vec![
                    "System Guard Secure Launch".into(),
                    configured(secure_launch),
                    "Secure Launch policy configuration".into(),
                ],
            ),
            hv_leaf(
                "hvs.6",
                vec![
                    "Secure Boot".into(),
                    configured(secure_boot),
                    "UEFI Secure Boot state reported by Windows".into(),
                ],
            ),
            hv_leaf(
                "hvs.7",
                vec![
                    "Hardware DEP / NX".into(),
                    if dep {
                        "Enabled".into()
                    } else {
                        "Disabled".into()
                    },
                    "Hardware no-execute page protection".into(),
                ],
            ),
        ],
    )]
}

pub fn hyperv_status() -> Result<HyperVData, BackendError> {
    let cpuid = cpuid_hypervisor_info();
    let logical_processors = {
        let count = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) };
        if count > 0 {
            count
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get() as u32)
                .unwrap_or(1)
        }
    };
    let yes_no = |value: bool| if value { "Yes" } else { "No" }.to_owned();
    let vendor = if cpuid.present && !cpuid.vendor.is_empty() {
        cpuid.vendor.clone()
    } else {
        "-".to_owned()
    };
    let signature = if cpuid.present && !cpuid.interface_signature.is_empty() {
        cpuid.interface_signature.clone()
    } else {
        "-".to_owned()
    };
    let max_leaf = if cpuid.present {
        format!("0x{:08X}", cpuid.max_leaf)
    } else {
        "-".to_owned()
    };
    let platform_rows = vec![
        hv_leaf(
            "hv-platform-present",
            vec![
                "Hypervisor present".into(),
                yes_no(cpuid.present),
                "CPUID reports that the operating system is running under a hypervisor".into(),
            ],
        ),
        hv_leaf(
            "hv-platform-vendor",
            vec![
                "Hypervisor vendor".into(),
                vendor.clone(),
                "Vendor identifier returned by the hypervisor CPUID range".into(),
            ],
        ),
        hv_leaf(
            "hv-platform-signature",
            vec![
                "Interface signature".into(),
                signature,
                "Hv#1 identifies the Microsoft Hyper-V compatible interface".into(),
            ],
        ),
        hv_leaf(
            "hv-platform-max-leaf",
            vec![
                "Maximum hypervisor CPUID leaf".into(),
                max_leaf,
                "Highest hypervisor information leaf advertised to the guest".into(),
            ],
        ),
        hv_leaf(
            "hv-platform-logical",
            vec![
                "Logical processors".into(),
                logical_processors.to_string(),
                "Active logical processors available to Windows".into(),
            ],
        ),
    ];

    let mut component_rows = Vec::new();
    let mut running_service_pids: Vec<(u32, String)> = Vec::new();
    for (service, description) in HYPERV_COMPONENTS {
        let (value, detail) = match crate::windows::security::services::service_status(service) {
            Ok(Some((state, pid))) => {
                let state_label = service_state_label(state);
                if state == SERVICE_RUNNING && pid != 0 {
                    running_service_pids.push((pid, service.to_owned()));
                }
                let detail = if state == SERVICE_RUNNING && pid != 0 {
                    format!("{description}; PID {pid}")
                } else {
                    description.to_owned()
                };
                (state_label, detail)
            }
            Ok(None) => ("Not installed".to_owned(), description.to_owned()),
            Err(error) => {
                log::warn!("查询 Hyper-V 组件服务 {service} 失败：{error}");
                ("Unknown".to_owned(), description.to_owned())
            }
        };
        component_rows.push(hv_leaf(
            &format!("hv-component-{service}"),
            vec![service.to_owned(), value, detail],
        ));
    }
    let info = vec![
        hv_group(
            "hv-group-platform",
            vec![
                "Platform Detection".into(),
                String::new(),
                "Processor and hypervisor capabilities visible to this system".into(),
            ],
            platform_rows,
        ),
        hv_group(
            "hv-group-components",
            vec![
                "Hyper-V Components".into(),
                String::new(),
                "Hyper-V, Host Compute Service, networking, and guest integration services".into(),
            ],
            component_rows,
        ),
    ];

    let hyper = hypercall_interface_tree(&cpuid);
    let security = hyperv_security_tree(&cpuid);

    let snapshot = match crate::windows::process::process::snapshot_processes() {
        Ok(snapshot) => snapshot,
        Err(error) => {
            log::warn!("无法获取进程快照：{error}；Hyper-V 相关进程列表将显示为空");
            Vec::new()
        }
    };
    let mut processes = Vec::new();
    for (pid, _, name) in snapshot {
        let lower = name.to_ascii_lowercase();
        let Some(role) = HYPERV_PROCESS_RULES
            .iter()
            .find(|(process, _)| *process == lower)
            .map(|(_, role)| *role)
        else {
            continue;
        };
        let details = crate::windows::process::process_details::query_scoped(
            pid,
            ProcessDetailsScope::BASIC | ProcessDetailsScope::SECURITY,
        )
        .inspect_err(|error| {
            log::warn!("查询虚拟化进程 {pid} 详情失败：{error}");
        })
        .ok();
        let user = details
            .as_ref()
            .map(|d| d.security_user.trim())
            .filter(|value| !value.is_empty() && *value != "-")
            .unwrap_or("")
            .to_owned();
        let path = details
            .as_ref()
            .map(|d| d.path.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .or_else(|| {
                let path = crate::windows::system::gui::process_path(pid);
                (!path.is_empty() && path != "-").then_some(path)
            })
            .unwrap_or_default();
        let command_line = details
            .as_ref()
            .map(|d| d.command_line.trim())
            .filter(|value| !value.is_empty() && *value != "-")
            .unwrap_or("")
            .to_owned();
        processes.push(vec![
            name,
            pid.to_string(),
            role.to_owned(),
            user,
            path,
            command_line,
        ]);
    }
    processes.sort_by_key(|row| {
        row.get(1)
            .and_then(|pid| pid.parse::<u32>().ok())
            .unwrap_or(u32::MAX)
    });
    let summary = if cpuid.present {
        format!(
            "Hypervisor detected: {}; virtualization processes: {}",
            if vendor == "-" {
                "Unknown"
            } else {
                vendor.as_str()
            },
            processes.len()
        )
    } else {
        format!(
            "Hypervisor not detected; virtualization processes: {}",
            processes.len()
        )
    };
    Ok(HyperVData {
        info,
        hyper,
        security,
        processes,
        summary,
    })
}
