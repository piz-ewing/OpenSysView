//! 安全与启动项操作请求编排。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Copy, Debug)]
pub enum DefenderExclusionAction {
    Add,
    Remove,
}

#[derive(Clone, Debug)]
pub struct DefenderExclusionRequest {
    pub action: DefenderExclusionAction,
    pub path: String,
    pub origin: Option<UiOrigin>,
}

impl DefenderExclusionRequest {
    pub fn new(action: DefenderExclusionAction, path: impl Into<String>) -> Self {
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

impl OperationRequest for DefenderExclusionRequest {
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
        match self.action {
            DefenderExclusionAction::Add => {
                crate::windows::security::security::add_defender_exclusion(self.path.trim())?
            }
            DefenderExclusionAction::Remove => {
                crate::windows::security::security::remove_defender_exclusion(self.path.trim())?
            }
        }
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct UpdatePauseRequest {
    pub enabled: bool,
    pub start: String,
    pub end: String,
    pub origin: Option<UiOrigin>,
}

impl UpdatePauseRequest {
    pub fn new(enabled: bool, start: impl Into<String>, end: impl Into<String>) -> Self {
        Self {
            enabled,
            start: start.into(),
            end: end.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for UpdatePauseRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::security::security::set_update_pause(self.enabled, &self.start, &self.end)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct DeleteStartupItemRequest {
    pub id: String,
    pub origin: Option<UiOrigin>,
}

impl DeleteStartupItemRequest {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for DeleteStartupItemRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = String;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "id" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<String>, AppError> {
        let name = crate::windows::security::startup::delete_startup_item(self.id.trim())?;
        Ok(OperationCompletion::Completed(name))
    }
}

#[derive(Clone, Debug)]
pub struct DeleteHijackItemRequest {
    pub id: String,
    pub origin: Option<UiOrigin>,
}

impl DeleteHijackItemRequest {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for DeleteHijackItemRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = String;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "id" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<String>, AppError> {
        let name = crate::windows::security::startup::delete_hijack_item(self.id.trim())?;
        Ok(OperationCompletion::Completed(name))
    }
}

pub(crate) struct EnableStartupApprovedRequest {
    pub id: String,
    pub origin: Option<UiOrigin>,
}

impl EnableStartupApprovedRequest {
    pub(crate) fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            origin: None,
        }
    }

    pub(crate) fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for EnableStartupApprovedRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = String;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "id" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<String>, AppError> {
        let name = crate::windows::security::startup::enable_startup_approved(self.id.trim())?;
        Ok(OperationCompletion::Completed(name))
    }
}

pub(crate) struct RestoreStartupItemRequest {
    pub entry: crate::windows::security::startup::DisabledStartup,
    pub origin: Option<UiOrigin>,
}

impl RestoreStartupItemRequest {
    pub(crate) fn new(entry: crate::windows::security::startup::DisabledStartup) -> Self {
        Self {
            entry,
            origin: None,
        }
    }

    pub(crate) fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for RestoreStartupItemRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = String;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<String>, AppError> {
        let name = crate::windows::security::startup::restore_startup_item(&self.entry)?;
        Ok(OperationCompletion::Completed(name))
    }
}

pub(crate) struct DisableStartupItemRequest {
    pub id: String,
    pub origin: Option<UiOrigin>,
}

impl DisableStartupItemRequest {
    pub(crate) fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            origin: None,
        }
    }

    pub(crate) fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for DisableStartupItemRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = crate::windows::security::startup::DisabledStartup;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "id" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let entry = crate::windows::security::startup::disable_startup_item(self.id.trim())?;
        Ok(OperationCompletion::Completed(entry))
    }
}

pub(crate) struct RestoreHijackItemRequest {
    pub entry: crate::windows::security::startup::DisabledHijack,
    pub origin: Option<UiOrigin>,
}

impl RestoreHijackItemRequest {
    pub(crate) fn new(entry: crate::windows::security::startup::DisabledHijack) -> Self {
        Self {
            entry,
            origin: None,
        }
    }

    pub(crate) fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for RestoreHijackItemRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = String;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<String>, AppError> {
        let name = crate::windows::security::startup::restore_hijack_item(&self.entry)?;
        Ok(OperationCompletion::Completed(name))
    }
}

pub(crate) struct DisableHijackItemRequest {
    pub id: String,
    pub origin: Option<UiOrigin>,
}

impl DisableHijackItemRequest {
    pub(crate) fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            origin: None,
        }
    }

    pub(crate) fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for DisableHijackItemRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = crate::windows::security::startup::DisabledHijack;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "id" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let entry = crate::windows::security::startup::disable_hijack_item(self.id.trim())?;
        Ok(OperationCompletion::Completed(entry))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SetProcessIntegrityRequest {
    pub pid: u32,
    pub rid: u32,
    pub origin: Option<UiOrigin>,
}

impl SetProcessIntegrityRequest {
    pub fn new(pid: u32, rid: u32) -> Self {
        Self {
            pid,
            rid,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for SetProcessIntegrityRequest {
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
        crate::windows::process::process_details::set_process_integrity(self.pid, self.rid)
            .map_err(|error| AppError::io("set process integrity", error))?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DefenderActionRequest {
    pub action: crate::windows::security::security::DefenderAction,
    pub origin: Option<UiOrigin>,
}

impl DefenderActionRequest {
    pub fn new(action: crate::windows::security::security::DefenderAction) -> Self {
        Self {
            action,
            origin: None,
        }
    }
}

impl OperationRequest for DefenderActionRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_defender_action_job(self.action);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DefenderProcessesRefreshRequest {
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for DefenderProcessesRefreshRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().refresh_defender_processes_job();
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DefenderExclusionsRefreshRequest {
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for DefenderExclusionsRefreshRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().refresh_defender_exclusions_job();
        Ok(OperationCompletion::Submitted)
    }
}
