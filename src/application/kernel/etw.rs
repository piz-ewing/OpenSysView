//! ETW 监控与栈符号请求。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

pub struct EtwStartRequest {
    pub categories: [bool; 4],
    pub rules: Vec<crate::windows::kernel::etw_monitor::EtwFilterRule>,
    pub elevated: bool,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for EtwStartRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = crate::windows::kernel::etw_monitor::EtwMonitorSession;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if !self.categories.iter().any(|enabled| *enabled) {
            return Err(ValidationError::MissingField { field: "category" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        if !self.elevated {
            return Err(AppError::Precondition(
                crate::application::error::PreconditionError::AdminRequired,
            ));
        }
        let session =
            crate::windows::kernel::etw_monitor::start_monitor(self.categories, self.rules, true)?;
        Ok(OperationCompletion::Completed(session))
    }
}

pub struct EtwStopRequest {
    pub session: crate::windows::kernel::etw_monitor::EtwMonitorSession,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for EtwStopRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        self.session.stop();
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct MonitorRefreshRequest {
    pub index: usize,
    pub start: bool,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for MonitorRefreshRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .load_monitor_job(self.index, self.start);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct MonitorLogImportRequest {
    pub table_key: String,
    pub path: std::path::PathBuf,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for MonitorLogImportRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.table_key.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "table_key" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .import_monitor_log_job(&self.table_key, &self.path);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct EtwStackSymbolsRequest {
    pub window_id: u64,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for EtwStackSymbolsRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .load_etw_stack_symbols_job(self.window_id);
        Ok(OperationCompletion::Submitted)
    }
}
