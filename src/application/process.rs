//! 进程相关 OperationRequest 试点。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};
use crate::domain::process::ProcessSignatureTarget;
use crate::domain::process_details::ProcessDetailsScope;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshReason {
    User,
    PageEnter,
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessRefreshRequest {
    pub reason: RefreshReason,
    pub origin: Option<UiOrigin>,
}

impl ProcessRefreshRequest {
    pub fn new(reason: RefreshReason) -> Self {
        Self {
            reason,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ProcessRefreshRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        log::debug!(
            "process refresh requested: reason={:?} id={}",
            self.reason,
            ctx.correlation_id
        );
        ctx.runtime.refresh_process_list(ctx.correlation_id)?;
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct ProcessSignatureVerifyRequest {
    pub targets: Vec<ProcessSignatureTarget>,
    pub single: bool,
    pub origin: Option<UiOrigin>,
}

impl ProcessSignatureVerifyRequest {
    pub fn new(targets: Vec<ProcessSignatureTarget>, single: bool) -> Self {
        Self {
            targets,
            single,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ProcessSignatureVerifyRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.targets.is_empty() {
            return Err(ValidationError::MissingField { field: "targets" });
        }
        if self.targets.iter().any(|target| target.pid == 0) {
            return Err(ValidationError::InvalidPid);
        }
        if self
            .targets
            .iter()
            .any(|target| target.path.trim().is_empty())
        {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_process_signature_verification_job(self.targets, self.single);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessDetailsRequest {
    pub pid: u32,
    pub scope: ProcessDetailsScope,
    pub origin: Option<UiOrigin>,
}

impl ProcessDetailsRequest {
    pub fn new(pid: u32, scope: ProcessDetailsScope) -> Self {
        Self {
            pid,
            scope,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ProcessDetailsRequest {
    const MODE: OperationMode = OperationMode::Async;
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

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .submit_process_details(self.pid, self.scope, ctx.correlation_id);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessTerminateRequest {
    pub pid: u32,
    pub origin: Option<UiOrigin>,
}

impl ProcessTerminateRequest {
    pub fn new(pid: u32) -> Self {
        Self { pid, origin: None }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ProcessTerminateRequest {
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

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.terminate_process(self.pid)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessRestartRequest {
    pub pid: u32,
    pub origin: Option<UiOrigin>,
}

impl ProcessRestartRequest {
    pub fn new(pid: u32) -> Self {
        Self { pid, origin: None }
    }
}

impl OperationRequest for ProcessRestartRequest {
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
        crate::windows::process::process_ops::restart_process(self.pid)
            .map_err(|error| AppError::io("restart process", error))?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ModuleUnloadRequest {
    pub pid: u32,
    pub base: u64,
    pub origin: Option<UiOrigin>,
}

impl ModuleUnloadRequest {
    pub fn new(pid: u32, base: u64) -> Self {
        Self {
            pid,
            base,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ModuleUnloadRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        if self.base == 0 {
            return Err(ValidationError::InvalidAddress);
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::process::process_ops::unload_module(self.pid, self.base)
            .map_err(|error| AppError::io("unload module", error))?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct ProcessPrivilegeRequest {
    pub pid: u32,
    pub name: String,
    pub action: crate::windows::process::process_details::PrivilegeAction,
    pub origin: Option<UiOrigin>,
}

impl ProcessPrivilegeRequest {
    pub fn new(
        pid: u32,
        name: impl Into<String>,
        action: crate::windows::process::process_details::PrivilegeAction,
    ) -> Self {
        Self {
            pid,
            name: name.into(),
            action,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ProcessPrivilegeRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        if self.name.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "privilege" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::process::process_details::adjust_process_privilege(
            self.pid,
            self.name.trim(),
            self.action,
        )
        .map_err(|error| AppError::io("adjust process privilege", error))?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct ProcessEnvEditRequest {
    pub pid: u32,
    pub original_name: Option<String>,
    pub new_name: Option<String>,
    pub new_value: Option<String>,
    pub origin: Option<UiOrigin>,
}

impl ProcessEnvEditRequest {
    pub fn new(
        pid: u32,
        original_name: Option<String>,
        new_name: Option<String>,
        new_value: Option<String>,
    ) -> Self {
        Self {
            pid,
            original_name,
            new_name,
            new_value,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ProcessEnvEditRequest {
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
        crate::windows::process::process_details::edit_process_environment(
            self.pid,
            self.original_name.as_deref(),
            self.new_name.as_deref(),
            self.new_value.as_deref(),
        )?;
        Ok(OperationCompletion::Completed(()))
    }
}

/// 判断一次异步过程采集结果是否仍是当前 UI 期望的结果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessRefreshDecision {
    /// 应用结果；`consumes_pending` 表示是否清除等待中的手动刷新期望。
    Apply { consumes_pending: bool },
    /// 旧请求晚到，丢弃且不修改当前 loading/期望状态。
    DropStale,
}

pub fn classify_process_refresh_result(
    pending: Option<u64>,
    result_correlation: Option<u64>,
) -> ProcessRefreshDecision {
    match (pending, result_correlation) {
        (Some(expected), Some(actual)) if expected != actual => ProcessRefreshDecision::DropStale,
        (Some(_), Some(_)) => ProcessRefreshDecision::Apply {
            consumes_pending: true,
        },
        (Some(_), None) | (None, _) => ProcessRefreshDecision::Apply {
            consumes_pending: false,
        },
    }
}

/// 异步详情结果只允许与当前期望 id 相同的结果回填。
pub fn accepts_process_details_result(expected: Option<u64>, actual: u64) -> bool {
    expected == Some(actual)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_process_refresh_result_is_dropped_without_clearing_newer_expectation() {
        // 先发 id=3，再发 id=4；期望仍为 4，此时 id=3 晚到必须丢弃且不清 4。
        let decision = classify_process_refresh_result(Some(4), Some(3));
        assert_eq!(decision, ProcessRefreshDecision::DropStale);
        assert_eq!(
            classify_process_refresh_result(Some(4), Some(4)),
            ProcessRefreshDecision::Apply {
                consumes_pending: true
            }
        );
        assert_eq!(
            classify_process_refresh_result(Some(4), None),
            ProcessRefreshDecision::Apply {
                consumes_pending: false
            }
        );
        assert_eq!(
            classify_process_refresh_result(None, None),
            ProcessRefreshDecision::Apply {
                consumes_pending: false
            }
        );
    }

    #[test]
    fn terminate_request_validates_pid() {
        assert!(ProcessTerminateRequest::new(0).validate().is_err());
        assert!(ProcessTerminateRequest::new(4).validate().is_ok());
    }

    #[test]
    fn stale_process_details_result_is_dropped() {
        assert!(!accepts_process_details_result(Some(4), 3));
        assert!(accepts_process_details_result(Some(4), 4));
        assert!(!accepts_process_details_result(None, 4));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessAuxAction {
    Memory,
    Handles,
    MemScan,
    Network,
    KcbSymbols,
    ThreadStackSymbols(u32),
}

#[derive(Clone, Copy, Debug)]
pub struct ProcessAuxRequest {
    pub pid: u32,
    pub action: ProcessAuxAction,
    pub origin: Option<UiOrigin>,
}

impl ProcessAuxRequest {
    pub fn new(pid: u32, action: ProcessAuxAction) -> Self {
        Self {
            pid,
            action,
            origin: None,
        }
    }
}

impl OperationRequest for ProcessAuxRequest {
    const MODE: OperationMode = OperationMode::Async;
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

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .run_process_aux_operation_job(self.pid, self.action);
        Ok(OperationCompletion::Submitted)
    }
}
