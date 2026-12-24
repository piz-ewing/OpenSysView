//! 服务/任务等系统写操作请求编排。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
    SetStartType(u32),
    Delete,
}

#[derive(Clone, Debug)]
pub struct ServiceActionRequest {
    pub action: ServiceAction,
    pub name: String,
    pub origin: Option<UiOrigin>,
}

impl ServiceActionRequest {
    pub fn new(action: ServiceAction, name: impl Into<String>) -> Self {
        Self {
            action,
            name: name.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ServiceActionRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.name.trim().is_empty() {
            return Err(ValidationError::MissingField {
                field: "service_name",
            });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        let name = self.name.trim();
        match self.action {
            ServiceAction::Start => {
                crate::windows::security::services::start_service(name)?;
            }
            ServiceAction::Stop => {
                crate::windows::security::services::stop_service(name)?;
            }
            ServiceAction::Restart => {
                crate::windows::security::services::restart_service(name)?;
            }
            ServiceAction::SetStartType(start_type) => {
                crate::windows::security::services::set_service_start_type(name, start_type)?;
            }
            ServiceAction::Delete => {
                crate::windows::security::services::delete_service(name)?;
            }
        }
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskAction {
    Run,
    Stop,
    Restart,
    SetEnabled(bool),
    Delete,
}

#[derive(Clone, Debug)]
pub struct TaskActionRequest {
    pub action: TaskAction,
    pub path: String,
    pub origin: Option<UiOrigin>,
}

impl TaskActionRequest {
    pub fn new(action: TaskAction, path: impl Into<String>) -> Self {
        Self {
            action,
            path: path.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for TaskActionRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "task_path" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        let path = self.path.trim();
        match self.action {
            TaskAction::Run => {
                crate::windows::security::tasks::run_task(path)?;
            }
            TaskAction::Stop => {
                crate::windows::security::tasks::stop_task(path)?;
            }
            TaskAction::Restart => {
                crate::windows::security::tasks::restart_task(path)?;
            }
            TaskAction::SetEnabled(enabled) => {
                crate::windows::security::tasks::set_task_enabled(path, enabled)?;
            }
            TaskAction::Delete => {
                crate::windows::security::tasks::delete_task(path)?;
            }
        }
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub enum StorageWriteAction {
    CreateDirectory {
        parent: String,
        name: String,
    },
    CreateRegistryKey {
        parent: String,
        name: String,
    },
    SetRegistryValue {
        key_path: String,
        name: String,
        kind: u32,
        data: String,
    },
    RenameRegistryKey {
        parent: String,
        old_name: String,
        new_name: String,
    },
    RenameRegistryValue {
        key_path: String,
        old_name: String,
        new_name: String,
    },
    RenamePath {
        path: String,
        new_name: String,
    },
    CopyPath {
        source: String,
        destination_dir: String,
    },
    DeletePath {
        path: String,
        permanent: bool,
    },
    DeleteRegistryKey {
        path: String,
    },
    DeleteRegistryValue {
        key_path: String,
        name: String,
    },
    SetFileAccess {
        path: String,
        deny: bool,
    },
    SetRhsAttributes {
        path: String,
        enable: bool,
    },
    RemovePendingOperation {
        index: usize,
    },
    ClearPendingOperations,
}

#[derive(Clone, Debug)]
pub struct StorageWriteRequest {
    pub action: StorageWriteAction,
    pub origin: Option<UiOrigin>,
}

impl StorageWriteRequest {
    pub fn new(action: StorageWriteAction) -> Self {
        Self {
            action,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for StorageWriteRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = String;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        match &self.action {
            StorageWriteAction::CreateDirectory { parent, name }
            | StorageWriteAction::CreateRegistryKey { parent, name } => {
                let _ = parent;
                if name.trim().is_empty() {
                    return Err(ValidationError::MissingField { field: "name" });
                }
            }
            StorageWriteAction::RenameRegistryKey { new_name, .. } => {
                if new_name.trim().is_empty() {
                    return Err(ValidationError::MissingField { field: "name" });
                }
            }
            StorageWriteAction::RenameRegistryValue { new_name, .. } => {
                if new_name.trim().is_empty() {
                    return Err(ValidationError::MissingField { field: "name" });
                }
            }
            StorageWriteAction::RenamePath { new_name, .. } => {
                if new_name.trim().is_empty() {
                    return Err(ValidationError::MissingField { field: "name" });
                }
            }
            StorageWriteAction::DeletePath { path, .. }
            | StorageWriteAction::DeleteRegistryKey { path } => {
                if path.trim().is_empty() {
                    return Err(ValidationError::MissingField { field: "path" });
                }
            }
            StorageWriteAction::SetFileAccess { path, .. }
            | StorageWriteAction::SetRhsAttributes { path, .. } => {
                if path.trim().is_empty() {
                    return Err(ValidationError::MissingField { field: "path" });
                }
            }
            StorageWriteAction::CopyPath {
                source,
                destination_dir,
            } => {
                if source.trim().is_empty() {
                    return Err(ValidationError::MissingField { field: "source" });
                }
                if destination_dir.trim().is_empty() {
                    return Err(ValidationError::MissingField {
                        field: "destination",
                    });
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<String>, AppError> {
        use crate::windows::storage::storage as api;
        let detail = match self.action {
            StorageWriteAction::CreateDirectory { parent, name } => {
                api::create_directory(&parent, &name)?
            }
            StorageWriteAction::CreateRegistryKey { parent, name } => {
                let created = api::create_registry_key(&parent, name.trim())?;
                created
                    .rsplit_once('\\')
                    .map(|(_, name)| name.to_owned())
                    .unwrap_or(created)
            }
            StorageWriteAction::SetRegistryValue {
                key_path,
                name,
                kind,
                data,
            } => {
                api::set_registry_value(&key_path, name.trim(), kind, &data)?;
                name.trim().to_owned()
            }
            StorageWriteAction::RenameRegistryKey {
                parent,
                old_name,
                new_name,
            } => {
                api::rename_registry_key(&parent, &old_name, &new_name)?;
                new_name.trim().to_owned()
            }
            StorageWriteAction::RenameRegistryValue {
                key_path,
                old_name,
                new_name,
            } => {
                api::rename_registry_value(&key_path, &old_name, &new_name)?;
                new_name.trim().to_owned()
            }
            StorageWriteAction::RenamePath { path, new_name } => {
                api::rename_path(&path, &new_name)?
            }
            StorageWriteAction::CopyPath {
                source,
                destination_dir,
            } => api::copy_path(&source, &destination_dir)?,
            StorageWriteAction::DeletePath { path, permanent } => {
                api::delete_path(&path, permanent)?;
                path
            }
            StorageWriteAction::DeleteRegistryKey { path } => {
                api::delete_registry_key(&path)?;
                path
            }
            StorageWriteAction::DeleteRegistryValue { key_path, name } => {
                api::delete_registry_value(&key_path, &name)?;
                name
            }
            StorageWriteAction::SetFileAccess { path, deny } => {
                api::set_file_access(&path, deny)?;
                path
            }
            StorageWriteAction::SetRhsAttributes { path, enable } => {
                api::set_rhs_attributes(&path, enable)?;
                path
            }
            StorageWriteAction::RemovePendingOperation { index } => {
                api::remove_pending_operation(index)?;
                String::new()
            }
            StorageWriteAction::ClearPendingOperations => {
                api::clear_pending_operations()?;
                String::new()
            }
        };
        Ok(OperationCompletion::Completed(detail))
    }
}

#[derive(Clone, Debug)]
pub struct ResourceDeleteRequest {
    pub path: String,
    pub key: crate::windows::system::pe_resources::ResourceKey,
    pub origin: Option<UiOrigin>,
}

impl ResourceDeleteRequest {
    pub fn new(
        path: impl Into<String>,
        key: crate::windows::system::pe_resources::ResourceKey,
    ) -> Self {
        Self {
            path: path.into(),
            key,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ResourceDeleteRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::system::pe_resources::delete_resource(&self.path, &self.key)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct ToolRepoUpdateRequest {
    pub repo_dir: String,
    pub origin: Option<UiOrigin>,
}

impl ToolRepoUpdateRequest {
    pub fn new(repo_dir: impl Into<String>) -> Self {
        Self {
            repo_dir: repo_dir.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ToolRepoUpdateRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::OneShot;
        use crate::windows::storage::tool_repo::{
            ActiveToolTask, ToolProgress, ToolTaskKind, ToolTaskResult, sync_tool_repo,
        };
        let progress = std::sync::Arc::new(ToolProgress::new());
        let job_progress = std::sync::Arc::clone(&progress);
        let repo_dir = self.repo_dir;
        let app = ctx.runtime.app_mut();
        let job = OneShot::spawn(move || {
            sync_tool_repo(&repo_dir, &job_progress).map(ToolTaskResult::RepoUpdated)
        });
        app.tool_task = Some(ActiveToolTask {
            kind: ToolTaskKind::Repo,
            progress,
            job,
        });
        app.rev_progress = 0.0;
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct ToolDownloadRequest {
    pub index: usize,
    pub entry: crate::domain::toolrepo::ToolEntry,
    pub repo_url: String,
    pub repo_dir: String,
    pub origin: Option<UiOrigin>,
}

impl ToolDownloadRequest {
    pub fn new(
        index: usize,
        entry: crate::domain::toolrepo::ToolEntry,
        repo_url: impl Into<String>,
        repo_dir: impl Into<String>,
    ) -> Self {
        Self {
            index,
            entry,
            repo_url: repo_url.into(),
            repo_dir: repo_dir.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ToolDownloadRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.entry.uri.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "uri" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::OneShot;
        use crate::windows::storage::tool_repo::{
            ActiveToolTask, ToolProgress, ToolTaskKind, ToolTaskResult, download_tool_package,
        };
        let progress = std::sync::Arc::new(ToolProgress::new());
        let job_progress = std::sync::Arc::clone(&progress);
        let repo_url = self.repo_url;
        let repo_dir = self.repo_dir;
        let uri = self.entry.uri.clone();
        let app = ctx.runtime.app_mut();
        let job = OneShot::spawn(move || {
            download_tool_package(&repo_url, &uri, &repo_dir, &job_progress)
                .map(|()| ToolTaskResult::ToolDownloaded)
        });
        app.tool_task = Some(ActiveToolTask {
            kind: ToolTaskKind::Tool(self.index),
            progress,
            job,
        });
        app.rev_progress = 0.0;
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct CleanerScanRequest {
    pub include_custom: bool,
    pub include_builtin: bool,
    pub custom_paths: String,
    pub custom_exts: String,
    pub origin: Option<UiOrigin>,
}

impl CleanerScanRequest {
    pub fn new(
        include_custom: bool,
        include_builtin: bool,
        custom_paths: impl Into<String>,
        custom_exts: impl Into<String>,
    ) -> Self {
        Self {
            include_custom,
            include_builtin,
            custom_paths: custom_paths.into(),
            custom_exts: custom_exts.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for CleanerScanRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if !self.include_custom && !self.include_builtin {
            return Err(ValidationError::InvalidField {
                field: "clean_scope",
                reason: "no clean scope selected".into(),
            });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::OneShot;
        use crate::windows::storage::cleaner::{
            ActiveCleanTask, CleanOutcome, CleanTaskKind, scan_junks_cancellable,
        };
        let include_custom = self.include_custom;
        let include_builtin = self.include_builtin;
        let custom_paths = self.custom_paths;
        let custom_exts = self.custom_exts;
        let app = ctx.runtime.app_mut();
        let job = OneShot::spawn_cancellable(move |cancel| {
            let task_cancel = cancel.clone();
            let (clusters, was_cancelled) = scan_junks_cancellable(
                include_custom,
                include_builtin,
                &custom_paths,
                &custom_exts,
                &|| task_cancel.is_cancelled(),
            );
            if was_cancelled {
                Err(AppError::Background(
                    crate::application::error::BackgroundError::Cancelled,
                ))
            } else {
                Ok(CleanOutcome::Scanned(clusters))
            }
        });
        app.clean_task = Some(ActiveCleanTask {
            kind: CleanTaskKind::Scan,
            job,
        });
        Ok(OperationCompletion::Submitted)
    }
}

pub struct CleanerCleanRequest {
    pub clusters: Vec<crate::windows::storage::cleaner::JunkCluster>,
    pub origin: Option<UiOrigin>,
}

impl CleanerCleanRequest {
    pub fn new(clusters: Vec<crate::windows::storage::cleaner::JunkCluster>) -> Self {
        Self {
            clusters,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for CleanerCleanRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::OneShot;
        use crate::windows::storage::cleaner::{
            ActiveCleanTask, CleanOutcome, CleanTaskKind, clean_junks_cancellable,
        };
        let clusters = self.clusters;
        let app = ctx.runtime.app_mut();
        let job = OneShot::spawn_cancellable(move |cancel| {
            let task_cancel = cancel.clone();
            Ok(CleanOutcome::Cleaned(clean_junks_cancellable(
                clusters,
                &|| task_cancel.is_cancelled(),
            )))
        });
        app.clean_task = Some(ActiveCleanTask {
            kind: CleanTaskKind::Clean,
            job,
        });
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageRefreshAction {
    Files,
    FilesRight,
    FsTree,
    Registry,
    RegistryValues,
    RegistryTree,
    Unlock,
    Pending,
}

#[derive(Clone, Copy, Debug)]
pub struct StorageRefreshRequest {
    pub action: StorageRefreshAction,
    pub origin: Option<UiOrigin>,
}

impl StorageRefreshRequest {
    pub fn new(action: StorageRefreshAction) -> Self {
        Self {
            action,
            origin: None,
        }
    }
}

impl OperationRequest for StorageRefreshRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().run_storage_refresh_job(self.action);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct ResourcePreviewRequest {
    pub path: String,
    pub mem_target: Option<(u32, u64, usize)>,
    pub size_of_headers: u64,
    pub sections: Vec<crate::domain::scanner::ScanSection>,
    pub icons: std::collections::HashMap<u16, (u64, usize)>,
    pub key: (u64, usize, u64),
    pub rva: u64,
    pub size: usize,
    pub root_type: String,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for ResourcePreviewRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().load_resource_preview_job(self);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct RegistryValueReadRequest {
    pub key_path: String,
    pub name: String,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for RegistryValueReadRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = (u32, String);

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.key_path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "key_path" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<(u32, String)>, AppError> {
        let value = crate::windows::storage::storage::get_registry_value_for_edit(
            &self.key_path,
            &self.name,
        )?;
        Ok(OperationCompletion::Completed(value))
    }
}
