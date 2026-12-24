//! Validation for files dropped onto path fields.

use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropField {
    DriverFile,
    Inf,
    ExternalExe,
    ExternalDriver,
    UnlockPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropReject {
    Missing,
    NotFile,
    NotFileOrFolder,
    WrongExtension,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropCheck {
    Accept,
    AcceptWithWarning,
    Reject(DropReject),
}

pub fn check_drop_path(field: DropField, path: &Path) -> DropCheck {
    match field {
        DropField::UnlockPath => {
            if path.is_file() || path.is_dir() {
                DropCheck::Accept
            } else if path.exists() {
                DropCheck::Reject(DropReject::NotFileOrFolder)
            } else {
                DropCheck::Reject(DropReject::Missing)
            }
        }
        _ => {
            if !path.is_file() {
                return DropCheck::Reject(if path.exists() {
                    DropReject::NotFile
                } else {
                    DropReject::Missing
                });
            }
            let extension = path
                .extension()
                .and_then(|ext| ext.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            match field {
                DropField::DriverFile => {
                    if matches!(extension.as_str(), "sys" | "drv") {
                        DropCheck::Accept
                    } else {
                        DropCheck::AcceptWithWarning
                    }
                }
                DropField::Inf => {
                    if extension == "inf" {
                        DropCheck::Accept
                    } else {
                        DropCheck::AcceptWithWarning
                    }
                }
                DropField::ExternalExe => {
                    if extension == "exe" {
                        DropCheck::Accept
                    } else {
                        DropCheck::Reject(DropReject::WrongExtension)
                    }
                }
                DropField::ExternalDriver => {
                    if extension == "sys" {
                        DropCheck::Accept
                    } else {
                        DropCheck::Reject(DropReject::WrongExtension)
                    }
                }
                DropField::UnlockPath => unreachable!(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DropCheck, DropField, DropReject, check_drop_path};
    use std::fs;
    use std::path::PathBuf;

    fn temp_file(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "opensysview-drop-test-{}-{name}",
            std::process::id()
        ));
        fs::write(&path, b"x").expect("write temp file");
        path
    }

    #[test]
    fn driver_extensions_follow_field_rules() {
        let sys = temp_file("driver.SYS");
        let inf = temp_file("driver.inf");
        let exe = temp_file("installer.exe");
        let txt = temp_file("notes.txt");
        assert_eq!(
            check_drop_path(DropField::DriverFile, &sys),
            DropCheck::Accept
        );
        assert_eq!(
            check_drop_path(DropField::DriverFile, &inf),
            DropCheck::AcceptWithWarning
        );
        assert_eq!(check_drop_path(DropField::Inf, &inf), DropCheck::Accept);
        assert_eq!(
            check_drop_path(DropField::Inf, &sys),
            DropCheck::AcceptWithWarning
        );
        assert_eq!(
            check_drop_path(DropField::ExternalExe, &exe),
            DropCheck::Accept
        );
        assert_eq!(
            check_drop_path(DropField::ExternalExe, &txt),
            DropCheck::Reject(DropReject::WrongExtension)
        );
        assert_eq!(
            check_drop_path(DropField::ExternalDriver, &sys),
            DropCheck::Accept
        );
        assert_eq!(
            check_drop_path(DropField::ExternalDriver, &exe),
            DropCheck::Reject(DropReject::WrongExtension)
        );
        for path in [sys, inf, exe, txt] {
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn missing_and_directory_paths_are_handled() {
        let dir = std::env::temp_dir();
        let missing = std::env::temp_dir().join("opensysview-drop-test-missing.sys");
        let _ = fs::remove_file(&missing);
        assert_eq!(
            check_drop_path(DropField::DriverFile, &dir),
            DropCheck::Reject(DropReject::NotFile)
        );
        assert_eq!(
            check_drop_path(DropField::DriverFile, &missing),
            DropCheck::Reject(DropReject::Missing)
        );
        assert_eq!(
            check_drop_path(DropField::UnlockPath, &dir),
            DropCheck::Accept
        );
        assert_eq!(
            check_drop_path(DropField::UnlockPath, &missing),
            DropCheck::Reject(DropReject::Missing)
        );
    }
}
