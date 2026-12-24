//! 扫描页的 PE 安全缓解检查。
//!
//! 输入直接复用扫描结果表（区段、加载配置等），不重复读取目标文件。

use crate::domain::common::parse_hex_u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityCheck {
    pub name: &'static str,
    pub enabled: Option<bool>,
    pub detail: String,
}

fn load_config_value(load_config: &[(String, String)], field: &str) -> Option<u64> {
    load_config
        .iter()
        .find(|(name, _)| name.trim().eq_ignore_ascii_case(field))
        .and_then(|(_, value)| parse_hex_u64(value))
}

/// 根据 PE 头 DllCharacteristics 与 LoadConfig 字段生成安全缓解检查结果。
pub fn security_checks(
    is_64: bool,
    dll_characteristics: Option<u16>,
    load_config: &[(String, String)],
) -> Result<Vec<SecurityCheck>, String> {
    let chars = dll_characteristics
        .ok_or_else(|| "缺少 PE DllCharacteristics 数据，请先完成 PE 扫描".to_owned())?;
    let security_cookie = load_config_value(load_config, "SecurityCookie").unwrap_or(0);
    let seh_table = load_config_value(load_config, "SEHandlerTable").unwrap_or(0);
    let seh_count = load_config_value(load_config, "SEHandlerCount").unwrap_or(0);
    let guard_cf_check = load_config_value(load_config, "GuardCFCheckFunctionPointer").unwrap_or(0);
    let cfg = (chars & 0x4000) != 0 || guard_cf_check != 0;
    let mut checks = vec![
        SecurityCheck {
            name: "ASLR",
            enabled: Some((chars & 0x0040) != 0),
            detail: "DYNAMIC_BASE".to_owned(),
        },
        SecurityCheck {
            name: "HighEntropyVA",
            enabled: is_64.then_some((chars & 0x0020) != 0),
            detail: if is_64 {
                "HIGH_ENTROPY_VA"
            } else {
                "仅 64 位适用"
            }
            .to_owned(),
        },
        SecurityCheck {
            name: "DEP",
            enabled: Some((chars & 0x0100) != 0),
            detail: "NX_COMPAT".to_owned(),
        },
        SecurityCheck {
            name: "CFG",
            enabled: Some(cfg),
            detail: "GUARD_CF / GuardCFCheckFunctionPointer".to_owned(),
        },
        SecurityCheck {
            name: "SafeSEH",
            enabled: if is_64 {
                None
            } else {
                Some(seh_table != 0 && seh_count != 0)
            },
            detail: if is_64 {
                "64 位使用展开表"
            } else {
                "SEHandlerTable / SEHandlerCount"
            }
            .to_owned(),
        },
        SecurityCheck {
            name: "GS",
            enabled: Some(security_cookie != 0),
            detail: "SecurityCookie".to_owned(),
        },
        SecurityCheck {
            name: "ForceIntegrity",
            enabled: Some((chars & 0x0080) != 0),
            detail: "FORCE_INTEGRITY".to_owned(),
        },
    ];
    checks.shrink_to_fit();
    Ok(checks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_checks_map_flags_and_load_config() {
        let load_config = vec![
            ("SecurityCookie".into(), "0x140010000".into()),
            ("SEHandlerTable".into(), "0".into()),
            ("SEHandlerCount".into(), "0".into()),
            ("GuardCFCheckFunctionPointer".into(), "0x140011000".into()),
        ];
        let checks = security_checks(false, Some(0x0140), &load_config).unwrap();
        let state = |name: &str| {
            checks
                .iter()
                .find(|check| check.name == name)
                .and_then(|check| check.enabled)
        };
        assert_eq!(state("ASLR"), Some(true));
        assert_eq!(state("DEP"), Some(true));
        assert_eq!(state("CFG"), Some(true));
        assert_eq!(state("GS"), Some(true));
        assert_eq!(state("ForceIntegrity"), Some(false));
        assert_eq!(state("SafeSEH"), Some(false));
        assert_eq!(state("HighEntropyVA"), None);

        let checks64 = security_checks(true, Some(0x0160), &load_config).unwrap();
        let state64 = |name: &str| {
            checks64
                .iter()
                .find(|check| check.name == name)
                .and_then(|check| check.enabled)
        };
        assert_eq!(state64("HighEntropyVA"), Some(true));
        assert_eq!(state64("SafeSEH"), None);
    }
}
