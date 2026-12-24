//! 轻量 OperationRequest 入口：request 类型即操作身份，`App::execute` 统一执行/记录/呈现。

use cpui::Window;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::app::App;
use crate::application::error::{AppError, ValidationError};

static NEXT_CORRELATION_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_correlation_id() -> u64 {
    NEXT_CORRELATION_ID.fetch_add(1, Ordering::Relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperationMode {
    Sync,
    Async,
}

pub enum OperationCompletion<T> {
    Completed(T),
    /// 异步任务已提交，并把窗口私有的任务句柄交还调用方轮询。
    SubmittedWith(T),
    Submitted,
    Failed,
}

impl<T> OperationCompletion<T> {
    /// 仅同步完成时返回业务结果；提交成功和失败都返回 None。
    pub fn completed(self) -> Option<T> {
        match self {
            Self::Completed(value) => Some(value),
            Self::SubmittedWith(_) | Self::Submitted | Self::Failed => None,
        }
    }

    /// 仅异步任务已提交并返回窗口私有句柄时返回值。
    pub fn submitted_value(self) -> Option<T> {
        match self {
            Self::SubmittedWith(value) => Some(value),
            Self::Completed(_) | Self::Submitted | Self::Failed => None,
        }
    }
}

/// 可选的 UI 入口追踪字段；不强制所有请求填写。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UiOrigin {
    pub page: &'static str,
    pub entry: &'static str,
}

/// 被动来源：用于权限不足提示去重与日志诊断。
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PassiveOrigin {
    PageEnter { page: usize },
    KernelTab { west: String, north: String },
    AutoRefresh { scope: String },
    DataJob { key: String },
}

/// 调用来源：主动操作与自动刷新/后台任务必须显式区分。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invocation {
    User { window: Window },
    Passive(PassiveOrigin),
}

pub trait OperationRequest {
    const MODE: OperationMode;
    type Output;

    fn ui_origin(&self) -> Option<UiOrigin> {
        None
    }

    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }

    fn execute(
        self,
        ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError>;
}

/// 连接现有 App/后台任务设施；不做全局 ID/审计表。
pub struct OperationRuntime<'a> {
    app: &'a mut App,
}

impl<'a> OperationRuntime<'a> {
    pub(crate) fn new(app: &'a mut App) -> Self {
        Self { app }
    }

    pub(crate) fn app_mut(&mut self) -> &mut App {
        self.app
    }

    pub(crate) fn submit_process_details(
        &mut self,
        pid: u32,
        scope: crate::domain::process_details::ProcessDetailsScope,
        correlation_id: u64,
    ) {
        self.app
            .submit_process_details_operation(pid, scope, correlation_id);
    }

    pub(crate) fn refresh_process_list(&mut self, correlation_id: u64) -> Result<(), AppError> {
        self.app.refresh_process_list_operation(correlation_id)
    }

    pub(crate) fn terminate_process(&mut self, pid: u32) -> Result<(), AppError> {
        crate::windows::process::process_ops::terminate_process(pid)
            .map_err(|error| AppError::io("terminate process", error))
    }
}

pub struct OperationContext<'a> {
    pub origin: Option<UiOrigin>,
    pub invocation: Invocation,
    pub correlation_id: u64,
    pub started_at: Instant,
    pub caller_file: Option<&'static str>,
    pub caller_line: Option<u32>,
    pub runtime: OperationRuntime<'a>,
}

impl<'a> OperationContext<'a> {
    #[track_caller]
    pub(crate) fn start(
        origin: Option<UiOrigin>,
        invocation: Invocation,
        correlation_id: u64,
        runtime: OperationRuntime<'a>,
    ) -> Self {
        let location = std::panic::Location::caller();
        Self {
            origin,
            invocation,
            correlation_id,
            started_at: Instant::now(),
            caller_file: Some(location.file()),
            caller_line: Some(location.line()),
            runtime,
        }
    }

    pub(crate) fn elapsed(&self) -> std::time::Duration {
        self.started_at.elapsed()
    }
}

#[cfg(test)]
mod tests {
    use super::OperationCompletion;

    #[test]
    fn completion_accessors_distinguish_completed_and_submitted() {
        assert_eq!(OperationCompletion::Completed(7).completed(), Some(7));
        assert_eq!(OperationCompletion::SubmittedWith(7).completed(), None);
        assert_eq!(
            OperationCompletion::SubmittedWith(7).submitted_value(),
            Some(7)
        );
        assert_eq!(OperationCompletion::<i32>::Submitted.completed(), None);
        assert_eq!(OperationCompletion::Failed::<i32>.completed(), None);
    }
}
