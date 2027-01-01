use super::super::*;

impl App {
    pub(crate) fn ctx_show_in_explorer(&mut self, path: &str) {
        let path = path.trim();
        let check = if path.is_empty() || path == "-" {
            Err(crate::application::error::ValidationError::message(
                "缺少文件路径",
            ))
        } else {
            Ok(())
        };
        if !self.ui_guard("定位到资源管理器", check) {
            return;
        }
        let request = crate::application::shell::OpenShellRequest::new(
            crate::application::shell::ShellOpenTarget::Explorer(path.to_owned()),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "storage",
            entry: "context_menu",
        });
        if self.execute_user(Ok(request)).completed().is_some() {
            self.notify_toast(Some(ToastMessage::info(format!(
                "{}: {path}",
                t!("located_in_explorer")
            ))));
        }
    }

    pub(crate) fn ctx_show_file_properties(&mut self, path: &str) {
        let check = if path.trim().is_empty() || path.trim() == "-" {
            Err(crate::application::error::ValidationError::message(
                "缺少文件路径",
            ))
        } else {
            Ok(())
        };
        if !self.ui_guard("属性", check) {
            return;
        }
        let request = crate::application::shell::OpenShellRequest::new(
            crate::application::shell::ShellOpenTarget::Properties(path.trim().to_owned()),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "storage",
            entry: "context_menu",
        });
        let _ = self.execute_user(Ok(request));
    }
}
