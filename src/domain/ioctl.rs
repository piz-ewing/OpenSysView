//! Windows IOCTL 控制码解析（CTL_CODE 位布局）。

/// 解析后的 IOCTL 控制码字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoctlCode {
    pub raw: u32,
    pub device_type: u16,
    pub access: u8,
    pub function: u16,
    pub method: u8,
}

impl IoctlCode {
    /// 解析十六进制 IOCTL 码（可带 `0x` 前缀）。
    pub fn parse(input: &str) -> Option<Self> {
        let text = input.trim();
        let hex = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        if hex.is_empty() || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return None;
        }
        let raw = u32::from_str_radix(hex, 16).ok()?;
        Some(Self {
            raw,
            device_type: (raw >> 16) as u16,
            access: ((raw >> 14) & 0x3) as u8,
            function: ((raw >> 2) & 0x0FFF) as u16,
            method: (raw & 0x3) as u8,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::IoctlCode;

    #[test]
    fn decodes_ctl_code_fields() {
        let code = IoctlCode::parse("0x222000").unwrap();
        assert_eq!(code.device_type, 0x22);
        assert_eq!(code.function, 0x800);
        assert_eq!(code.access, 0);
        assert_eq!(code.method, 0);

        let code = IoctlCode::parse("222003").unwrap();
        assert_eq!(code.device_type, 0x22);
        assert_eq!(code.function, 0x800);
        assert_eq!(code.access, 0);
        assert_eq!(code.method, 3);
    }

    #[test]
    fn rejects_invalid_ioctl_text() {
        assert!(IoctlCode::parse("").is_none());
        assert!(IoctlCode::parse("xyz").is_none());
        assert!(IoctlCode::parse("0x1FFFFFFFF").is_none());
    }
}
