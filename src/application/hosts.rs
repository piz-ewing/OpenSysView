//! Hosts file read/write/backup/delete application requests.

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub enum HostsFileOutcome {
    Saved(std::path::PathBuf),
    BackedUp {
        name: String,
        path: std::path::PathBuf,
    },
    Deleted {
        name: String,
        path: std::path::PathBuf,
    },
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
        ctx.runtime
            .app_mut()
            .submit_hosts_read_job(self.label, self.path);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct HostsDeleteRequest {
    pub path: String,
    pub name: String,
    pub origin: Option<UiOrigin>,
}

impl HostsDeleteRequest {
    pub fn new(path: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            name: name.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for HostsDeleteRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if !crate::windows::kernel::system::is_hosts_backup_file_name(&self.name) {
            return Err(ValidationError::message(
                "hosts delete may only remove hosts backup files",
            ));
        }
        let path = std::path::Path::new(&self.path);
        let hosts = crate::windows::kernel::system::hosts_path();
        if path.file_name().and_then(|name| name.to_str()) != Some(self.name.as_str())
            || path.parent() != hosts.parent()
        {
            return Err(ValidationError::message(
                "hosts backup path must stay in the hosts directory",
            ));
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_hosts_delete_job(self.path, self.name);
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
        ctx.runtime
            .app_mut()
            .submit_hosts_write_job(self.path, self.content, self.backup_name);
        Ok(OperationCompletion::Submitted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::operation::OperationRequest;

    #[test]
    fn hosts_delete_request_only_accepts_backup_files_in_hosts_dir() {
        let hosts = crate::windows::kernel::system::hosts_path();
        let dir = hosts.parent().expect("hosts directory");
        let valid = HostsDeleteRequest::new(
            dir.join("hosts.20261231-120000.bak").display().to_string(),
            "hosts.20261231-120000.bak",
        );
        assert!(valid.validate().is_ok());

        for (path, name) in [
            (dir.join("hosts").display().to_string(), "hosts".to_owned()),
            (
                dir.join("hosts.bak").display().to_string(),
                "hosts.bak".to_owned(),
            ),
            (
                dir.join("hosts.abc.bak").display().to_string(),
                "hosts.abc.bak".to_owned(),
            ),
            (
                "C:\\Temp\\hosts.20261231-120000.bak".to_owned(),
                "hosts.20261231-120000.bak".to_owned(),
            ),
            (
                dir.join("hosts.20261231-120000.bak").display().to_string(),
                "hosts.20261231-120001.bak".to_owned(),
            ),
        ] {
            assert!(
                HostsDeleteRequest::new(path, name).validate().is_err(),
                "invalid hosts delete request was accepted"
            );
        }
    }
}
