//! Shared wiring from external file drops to OpenSysView path fields.

use cpui::{Response, Ui, t};
use std::path::Path;

use crate::app::App;
use crate::domain::drop_files::{DropCheck, DropField, DropReject, check_drop_path};
use crate::ui::toast::ToastMessage;

impl App {
    /// Registers `response` as a file drop target for `field` and applies a taken drop.
    ///
    /// Returns whether a path was accepted into the field.
    pub(crate) fn register_drop_field(
        &mut self,
        ui: &mut Ui<'_>,
        response: &Response,
        field: DropField,
        next_hover: &mut Option<DropField>,
    ) -> bool {
        self.register_drop_zone(ui, response, field, |_| field, next_hover)
    }

    /// Registers a drop zone whose target field is picked from the dropped files.
    pub(crate) fn register_drop_zone(
        &mut self,
        ui: &mut Ui<'_>,
        response: &Response,
        hover_field: DropField,
        pick_field: impl FnOnce(&cpui::FileDrop) -> DropField,
        next_hover: &mut Option<DropField>,
    ) -> bool {
        let mut target = ui.file_drop_target(response);
        if target.hovered() {
            *next_hover = Some(hover_field);
        }
        let taken = target.drop();
        drop(target);
        if let Some(drop) = taken {
            self.apply_drop_field(pick_field(&drop), drop)
        } else {
            false
        }
    }

    pub(crate) fn apply_drop_field(&mut self, field: DropField, drop: cpui::FileDrop) -> bool {
        let Some(path) = drop.paths.first().cloned() else {
            return false;
        };
        let multiple = drop.paths.len() > 1;
        match check_drop_path(field, &path) {
            DropCheck::Reject(reason) => {
                log::warn!(
                    "Rejected dropped path for {field:?}: {} ({reason:?})",
                    path.display()
                );
                let key = reject_key(field, reason);
                self.toast = Some(ToastMessage::warn(t!(key).to_string()));
                false
            }
            check @ (DropCheck::Accept | DropCheck::AcceptWithWarning) => {
                self.set_drop_field_path(field, &path);
                log::info!("Accepted dropped path for {field:?}: {}", path.display());
                if multiple {
                    log::warn!(
                        "Multiple files dropped; only the first is used: {}",
                        path.display()
                    );
                    self.toast = Some(ToastMessage::warn(
                        t!("only_first_dropped_file_used").to_string(),
                    ));
                } else if matches!(check, DropCheck::AcceptWithWarning) {
                    log::warn!(
                        "Dropped file extension is unusual for {field:?}: {}",
                        path.display()
                    );
                    let key = warning_key(field);
                    self.toast = Some(ToastMessage::warn(t!(key).to_string()));
                }
                true
            }
        }
    }

    fn set_drop_field_path(&mut self, field: DropField, path: &Path) {
        let text = path.to_string_lossy().into_owned();
        match field {
            DropField::DriverFile => self.k_driver_file = text,
            DropField::Inf => self.k_inf = text,
            DropField::ExternalExe => self.k_external_exe = text,
            DropField::ExternalDriver => self.k_external_driver = text,
            DropField::UnlockPath => self.k_unlock_path = text,
        }
    }
}

fn warning_key(field: DropField) -> &'static str {
    match field {
        DropField::DriverFile => "driver_file_extension_warning",
        DropField::Inf => "inf_file_extension_warning",
        _ => "dropped_file_extension_warning",
    }
}

fn reject_key(field: DropField, reason: DropReject) -> &'static str {
    match reason {
        DropReject::Missing => "dropped_path_missing",
        DropReject::NotFile => "dropped_path_not_file",
        DropReject::NotFileOrFolder => "dropped_path_not_file_or_folder",
        DropReject::WrongExtension => match field {
            DropField::ExternalExe => "external_exe_drop_wrong_extension",
            DropField::ExternalDriver => "external_driver_drop_wrong_extension",
            _ => "dropped_path_wrong_extension",
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drop_feedback_names_expected_file_type() {
        assert_eq!(
            warning_key(DropField::DriverFile),
            "driver_file_extension_warning"
        );
        assert_eq!(warning_key(DropField::Inf), "inf_file_extension_warning");
        assert_eq!(
            reject_key(DropField::ExternalExe, DropReject::WrongExtension),
            "external_exe_drop_wrong_extension"
        );
        assert_eq!(
            reject_key(DropField::ExternalDriver, DropReject::WrongExtension),
            "external_driver_drop_wrong_extension"
        );
        assert_eq!(
            reject_key(DropField::ExternalDriver, DropReject::NotFile),
            "dropped_path_not_file"
        );
    }
}
