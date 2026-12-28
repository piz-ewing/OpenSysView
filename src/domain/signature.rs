use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SignatureStatus {
    Valid,
    Unsigned,
    Invalid,
    VerifyFailed,
    Inaccessible,
}

impl SignatureStatus {
    #[cfg(test)]
    pub const ALL: [Self; 5] = [
        Self::Valid,
        Self::Unsigned,
        Self::Invalid,
        Self::VerifyFailed,
        Self::Inaccessible,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Unsigned => "unsigned",
            Self::Invalid => "invalid",
            Self::VerifyFailed => "verify_failed",
            Self::Inaccessible => "inaccessible",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Valid => "有效",
            Self::Unsigned => "未签名",
            Self::Invalid => "无效",
            Self::VerifyFailed => "校验失败",
            Self::Inaccessible => "无法访问",
        }
    }

    pub fn color_index(self) -> usize {
        match self {
            Self::Valid => 10,
            Self::Unsigned => 11,
            Self::Invalid => 12,
            Self::VerifyFailed => 13,
            Self::Inaccessible => 14,
        }
    }

    pub fn cell_class(self) -> &'static str {
        match self {
            Self::Valid => "sig-valid",
            Self::Unsigned => "sig-unsigned",
            Self::Invalid => "sig-invalid",
            Self::VerifyFailed => "sig-verify-failed",
            Self::Inaccessible => "sig-inaccessible",
        }
    }

    pub fn from_cell_class(class: &str) -> Option<Self> {
        match class {
            "sig-valid" => Some(Self::Valid),
            "sig-unsigned" => Some(Self::Unsigned),
            "sig-invalid" => Some(Self::Invalid),
            "sig-verify-failed" => Some(Self::VerifyFailed),
            "sig-inaccessible" => Some(Self::Inaccessible),
            _ => None,
        }
    }

    pub fn from_wintrust_code(code: u32) -> Self {
        const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
        const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
        const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
        const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
        const TRUST_E_SUBJECT_NOT_TRUSTED: u32 = 0x800B_0004;
        const TRUST_E_CERT_SIGNATURE: u32 = 0x8009_6004;
        const TRUST_E_TIME_STAMP: u32 = 0x8009_6005;
        const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
        const TRUST_E_BASIC_CONSTRAINTS: u32 = 0x8009_6019;
        const NTE_BAD_SIGNATURE: u32 = 0x8009_0006;
        const CRYPT_E_REVOKED: u32 = 0x8009_2010;

        if code == 0 {
            return Self::Valid;
        }
        if matches!(
            code,
            TRUST_E_PROVIDER_UNKNOWN | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_NOSIGNATURE
        ) {
            return Self::Unsigned;
        }
        if matches!(
            code,
            TRUST_E_EXPLICIT_DISTRUST
                | TRUST_E_SUBJECT_NOT_TRUSTED
                | TRUST_E_CERT_SIGNATURE
                | TRUST_E_TIME_STAMP
                | TRUST_E_BAD_DIGEST
                | TRUST_E_BASIC_CONSTRAINTS
                | NTE_BAD_SIGNATURE
                | CRYPT_E_REVOKED
        ) {
            return Self::Invalid;
        }
        if matches!(code & 0xFFFF, 2 | 3 | 5 | 6 | 32 | 33 | 123 | 161 | 1920)
            && (code & 0xFFFF_0000) == 0x8007_0000
        {
            return Self::Inaccessible;
        }
        Self::VerifyFailed
    }
}

impl fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureResult {
    pub status: SignatureStatus,
    pub signer: Option<String>,
    pub error: Option<String>,
}

impl SignatureResult {
    pub fn valid(signer: Option<String>) -> Self {
        Self {
            status: SignatureStatus::Valid,
            signer,
            error: None,
        }
    }

    pub fn unsigned(signer: Option<String>) -> Self {
        Self {
            status: SignatureStatus::Unsigned,
            signer,
            error: None,
        }
    }

    pub fn invalid(signer: Option<String>, error: impl Into<String>) -> Self {
        Self {
            status: SignatureStatus::Invalid,
            signer,
            error: Some(error.into()),
        }
    }

    pub fn verify_failed(signer: Option<String>, error: impl Into<String>) -> Self {
        Self {
            status: SignatureStatus::VerifyFailed,
            signer,
            error: Some(error.into()),
        }
    }

    pub fn inaccessible(error: impl Into<String>) -> Self {
        Self {
            status: SignatureStatus::Inaccessible,
            signer: None,
            error: Some(error.into()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignatureBatchItem {
    pub path: String,
    pub result: SignatureResult,
    pub cached: bool,
}

pub fn normalize_signature_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"');
    let trimmed = if let Some(rest) = trimmed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = trimmed.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        trimmed.to_owned()
    };
    trimmed.replace('/', "\\").to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_wintrust_codes() {
        assert_eq!(
            SignatureStatus::from_wintrust_code(0),
            SignatureStatus::Valid
        );
        assert_eq!(
            SignatureStatus::from_wintrust_code(0x800B_0100),
            SignatureStatus::Unsigned
        );
        assert_eq!(
            SignatureStatus::from_wintrust_code(0x800B_0003),
            SignatureStatus::Unsigned
        );
        assert_eq!(
            SignatureStatus::from_wintrust_code(0x8009_6010),
            SignatureStatus::Invalid
        );
        assert_eq!(
            SignatureStatus::from_wintrust_code(0x800B_0004),
            SignatureStatus::Invalid
        );
        assert_eq!(
            SignatureStatus::from_wintrust_code(0x800B_0109),
            SignatureStatus::VerifyFailed
        );
        assert_eq!(
            SignatureStatus::from_wintrust_code(0x8007_0005),
            SignatureStatus::Inaccessible
        );
        assert_eq!(
            SignatureStatus::from_wintrust_code(0x8000_4005),
            SignatureStatus::VerifyFailed
        );
    }

    #[test]
    fn normalizes_windows_paths_for_cache_and_deduplication() {
        assert_eq!(
            normalize_signature_path(r#" "C:/Windows/System32/NTDLL.DLL" "#),
            r"c:\windows\system32\ntdll.dll"
        );
        assert_eq!(
            normalize_signature_path(r"\\?\C:\Windows\notepad.exe"),
            r"c:\windows\notepad.exe"
        );
        assert_eq!(
            normalize_signature_path(r"\\?\UNC\server\share\app.exe"),
            r"\\server\share\app.exe"
        );
    }

    #[test]
    fn status_metadata_is_stable() {
        for status in SignatureStatus::ALL {
            assert_eq!(
                SignatureStatus::from_cell_class(status.cell_class()),
                Some(status)
            );
            assert!(!status.label_zh().is_empty());
            assert!(!status.code().is_empty());
        }
        assert_eq!(
            SignatureStatus::ALL
                .iter()
                .map(|status| status.color_index())
                .collect::<Vec<_>>(),
            vec![10, 11, 12, 13, 14]
        );
    }
}
