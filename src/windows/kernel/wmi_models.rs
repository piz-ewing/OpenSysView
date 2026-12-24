//! 稳定 WMI schema 的 typed 反序列化模型，避免逐字段 HashMap 查找与 Variant clone。
use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum Boolish {
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
}

impl Boolish {
    pub(crate) fn as_bool(&self) -> bool {
        match self {
            Self::Bool(value) => *value,
            Self::Unsigned(value) => *value != 0,
            Self::Signed(value) => *value != 0,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum U32List {
    One(u32),
    Many(Vec<u32>),
}

impl U32List {
    pub(crate) fn contains(&self, value: u32) -> bool {
        match self {
            Self::One(single) => *single == value,
            Self::Many(values) => values.contains(&value),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub(crate) enum StringList {
    One(String),
    Many(Vec<String>),
}

impl StringList {
    pub(crate) fn into_values(self) -> Vec<String> {
        match self {
            Self::One(value) => vec![value],
            Self::Many(values) => values,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct AntiVirusProduct {
    #[serde(default, rename = "displayName")]
    pub display_name: String,
    #[serde(default, rename = "productState")]
    pub product_state: u32,
    #[serde(default, rename = "timestamp")]
    pub timestamp: String,
    #[serde(default, rename = "pathToSignedProductExe")]
    pub path_to_signed_product_exe: String,
    #[serde(default, rename = "instanceGuid")]
    pub instance_guid: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MpComputerStatus {
    #[serde(default, rename = "RealTimeProtectionEnabled")]
    pub real_time_protection_enabled: Option<Boolish>,
    #[serde(default, rename = "IsTamperProtected")]
    pub is_tamper_protected: Option<Boolish>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MpPreferenceRealtime {
    #[serde(default, rename = "DisableRealtimeMonitoring")]
    pub disable_realtime_monitoring: Option<Boolish>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MpPreferenceExclusions {
    #[serde(default, rename = "ExclusionPath")]
    pub exclusion_path: Option<StringList>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceGuardRuntime {
    #[serde(default, rename = "VirtualizationBasedSecurityStatus")]
    pub virtualization_based_security_status: Option<u32>,
    #[serde(default, rename = "SecurityServicesRunning")]
    pub security_services_running: Option<U32List>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DeviceGuardConfig {
    #[serde(default, rename = "VirtualizationBasedSecurityStatus")]
    pub virtualization_based_security_status: Option<u32>,
    #[serde(default, rename = "SecurityServicesRunning")]
    pub security_services_running: Option<U32List>,
    #[serde(default, rename = "SecurityServicesConfigured")]
    pub security_services_configured: Option<U32List>,
}
