//! Hosts 与内核页签刷新请求。

use crate::application::error::AppError;
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub struct KernelTabRefreshRequest {
    pub west: String,
    pub north: String,
    pub origin: Option<UiOrigin>,
}

impl KernelTabRefreshRequest {
    pub fn new(west: impl Into<String>, north: impl Into<String>) -> Self {
        Self {
            west: west.into(),
            north: north.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for KernelTabRefreshRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .refresh_kernel_tab_job(&self.west, &self.north);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct HostsReadRequest {
    pub label: String,
    pub path: String,
    pub origin: Option<UiOrigin>,
}

impl HostsReadRequest {
    pub fn new(label: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            path: path.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for HostsReadRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::OneShot;
        let app = ctx.runtime.app_mut();
        let wake = app.background_wake();
        let label = self.label;
        let path = self.path;
        app.k_hosts_loading_label = Some(label.clone());
        let job_label = label;
        app.k_hosts_read_job = Some(OneShot::spawn_wake_optional(
            move || {
                let result = std::fs::read_to_string(&path)
                    .map_err(|error| AppError::io("read hosts file", error));
                (job_label, result)
            },
            wake,
        ));
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct HostsWriteRequest {
    pub path: String,
    pub content: String,
    pub backup_name: Option<String>,
    pub origin: Option<UiOrigin>,
}

impl HostsWriteRequest {
    pub fn new(path: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            content: content.into(),
            backup_name: None,
            origin: None,
        }
    }

    pub fn backup(
        path: impl Into<String>,
        content: impl Into<String>,
        name: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            content: content.into(),
            backup_name: Some(name.into()),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for HostsWriteRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::OneShot;
        use crate::ui::pages::kernel::HostsWriteOutcome;
        let app = ctx.runtime.app_mut();
        let wake = app.background_wake();
        let path = std::path::PathBuf::from(self.path);
        let content = self.content;
        let backup_name = self.backup_name;
        app.k_hosts_write_job = Some(OneShot::spawn_wake_optional(
            move || match backup_name {
                Some(name) => crate::services::atomic_file::atomic_write(&path, content.as_bytes())
                    .map(|()| HostsWriteOutcome::BackedUp {
                        name,
                        path: path.clone(),
                    })
                    .map_err(|error| AppError::io("backup hosts file", error)),
                None => crate::services::atomic_file::atomic_write(&path, content.as_bytes())
                    .map(|()| HostsWriteOutcome::Saved(path.clone()))
                    .map_err(|error| AppError::io("write hosts file", error)),
            },
            wake,
        ));
        Ok(OperationCompletion::Submitted)
    }
}
