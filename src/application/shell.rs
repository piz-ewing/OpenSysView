//! 桌面 Shell / 剪贴板 / 环境变量操作请求编排。

use std::path::Path;

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub enum ShellOpenTarget {
    Url(String),
    Folder(String),
    File(String),
    Explorer(String),
    Properties(String),
    SystemConsole(String),
    RegistryEditor,
    CmdPrompt(String),
    EditTextFile(String),
}

impl ShellOpenTarget {
    fn is_empty_string(&self) -> Option<&'static str> {
        match self {
            Self::Url(value) | Self::Folder(value) | Self::File(value) => {
                value.trim().is_empty().then_some("target")
            }
            Self::Explorer(value) | Self::Properties(value) | Self::SystemConsole(value) => {
                value.trim().is_empty().then_some("target")
            }
            Self::CmdPrompt(value) | Self::EditTextFile(value) => {
                value.trim().is_empty().then_some("path")
            }
            Self::RegistryEditor => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct OpenShellRequest {
    pub target: ShellOpenTarget,
    pub origin: Option<UiOrigin>,
}

impl OpenShellRequest {
    pub fn new(target: ShellOpenTarget) -> Self {
        Self {
            target,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for OpenShellRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if let Some(field) = self.target.is_empty_string() {
            return Err(ValidationError::MissingField { field });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::windows::system::desktop as api;
        match self.target {
            ShellOpenTarget::Url(url) => api::open_url(url.trim())?,
            ShellOpenTarget::Folder(path) => api::open_folder(path.trim())?,
            ShellOpenTarget::File(path) => api::open_file(path.trim())?,
            ShellOpenTarget::Explorer(path) => api::show_in_explorer(path.trim())?,
            ShellOpenTarget::Properties(path) => api::show_file_properties(path.trim())?,
            ShellOpenTarget::SystemConsole(console) => api::open_system_console(console.trim())?,
            ShellOpenTarget::RegistryEditor => api::open_registry_editor()?,
            ShellOpenTarget::CmdPrompt(path) => api::open_cmd_prompt(Path::new(path.trim()))?,
            ShellOpenTarget::EditTextFile(path) => api::edit_text_file(path.trim())?,
        }
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct SetClipboardTextRequest {
    pub text: String,
    pub origin: Option<UiOrigin>,
}

impl SetClipboardTextRequest {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for SetClipboardTextRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = usize;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<usize>, AppError> {
        let count = crate::windows::system::desktop::set_clipboard_text(&self.text)?;
        Ok(OperationCompletion::Completed(count))
    }
}

#[derive(Clone, Debug)]
pub struct SetEnvironmentVariableRequest {
    pub name: String,
    pub value: Option<String>,
    pub origin: Option<UiOrigin>,
}

impl SetEnvironmentVariableRequest {
    pub fn new(name: impl Into<String>, value: Option<String>) -> Self {
        Self {
            name: name.into(),
            value,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for SetEnvironmentVariableRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.name.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "name" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::system::desktop::set_environment_variable(
            self.name.trim(),
            self.value.as_deref(),
        )?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct FlushDnsRequest {
    pub origin: Option<UiOrigin>,
}

impl FlushDnsRequest {
    pub fn new() -> Self {
        Self { origin: None }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for FlushDnsRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::system::desktop::flush_dns()?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct LaunchToolEntryRequest {
    pub entry: crate::domain::toolrepo::ToolEntry,
    pub repo_dir: String,
    pub origin: Option<UiOrigin>,
}

impl LaunchToolEntryRequest {
    pub fn new(entry: crate::domain::toolrepo::ToolEntry, repo_dir: impl Into<String>) -> Self {
        Self {
            entry,
            repo_dir: repo_dir.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for LaunchToolEntryRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::system::desktop::launch_tool_entry(&self.entry, &self.repo_dir)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct LaunchToolRequest {
    pub name: String,
    pub repo_dir: String,
    pub origin: Option<UiOrigin>,
}

impl LaunchToolRequest {
    pub fn new(name: impl Into<String>, repo_dir: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            repo_dir: repo_dir.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for LaunchToolRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::system::desktop::launch_tool(&self.name, &self.repo_dir)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct CreateToolShortcutRequest {
    pub entry: crate::domain::toolrepo::ToolEntry,
    pub repo_dir: String,
    pub origin: Option<UiOrigin>,
}

impl CreateToolShortcutRequest {
    pub fn new(entry: crate::domain::toolrepo::ToolEntry, repo_dir: impl Into<String>) -> Self {
        Self {
            entry,
            repo_dir: repo_dir.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for CreateToolShortcutRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = std::path::PathBuf;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<std::path::PathBuf>, AppError> {
        let path = crate::windows::system::desktop::create_tool_desktop_shortcut(
            &self.entry,
            &self.repo_dir,
        )?;
        Ok(OperationCompletion::Completed(path))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RunAsUserRequest {
    pub pid: u32,
    pub origin: Option<UiOrigin>,
}

impl RunAsUserRequest {
    pub fn new(pid: u32) -> Self {
        Self { pid, origin: None }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for RunAsUserRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::system::desktop::run_as_user(self.pid)
            .map_err(|error| AppError::io("run as user", error))?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SetContextMenuRequest {
    pub enabled: bool,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for SetContextMenuRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::storage::registry::set_context_menu(self.enabled)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SetAutostartRequest {
    pub enabled: bool,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for SetAutostartRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::storage::registry::set_autostart(self.enabled)?;
        Ok(OperationCompletion::Completed(()))
    }
}

pub struct AcquireSingleInstanceRequest {
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for AcquireSingleInstanceRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = crate::windows::system::instance::Acquire;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        Ok(OperationCompletion::Completed(
            crate::windows::system::instance::acquire(crate::windows::system::instance::MUTEX_NAME),
        ))
    }
}
