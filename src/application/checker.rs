//! OperationRunner：统一记录 request 类型、correlation_id、耗时与结果。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{OperationCompletion, OperationContext, OperationRequest};

pub struct OperationRunner {
    request_type: &'static str,
}

impl OperationRunner {
    pub fn new(request_type: &'static str) -> Self {
        Self { request_type }
    }

    pub fn for_request<R>() -> Self {
        Self::new(std::any::type_name::<R>())
    }

    /// 执行一次 typed request：请求参数校验 -> execute -> 统一记录日志。
    pub fn run<R: OperationRequest>(
        &self,
        request: R,
        ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<R::Output>, AppError> {
        log::debug!(
            "operation start: request={} mode={:?} id={} origin={:?} invocation={:?} caller={}:{}",
            self.request_type,
            R::MODE,
            ctx.correlation_id,
            ctx.origin,
            ctx.invocation,
            ctx.caller_file.unwrap_or("<unknown>"),
            ctx.caller_line.unwrap_or(0)
        );
        if let Err(error) = request.validate() {
            let error = AppError::from(error);
            log::warn!(
                "operation rejected: request={} id={} origin={:?}: {error}",
                self.request_type,
                ctx.correlation_id,
                ctx.origin
            );
            return Err(error);
        }
        let result = request.execute(ctx);
        let elapsed = ctx.elapsed();
        match &result {
            Ok(completion) => {
                let state = match completion {
                    OperationCompletion::Completed(_) => "completed",
                    OperationCompletion::Submitted | OperationCompletion::SubmittedWith(_) => {
                        "submitted"
                    }
                    OperationCompletion::Failed => "failed",
                };
                log::debug!(
                    "operation {state}: request={} id={} elapsed_ms={}",
                    self.request_type,
                    ctx.correlation_id,
                    elapsed.as_millis()
                );
            }
            Err(error) => {
                log::warn!(
                    "operation failed: request={} id={} elapsed_ms={}: {error}",
                    self.request_type,
                    ctx.correlation_id,
                    elapsed.as_millis()
                );
            }
        }
        result
    }

    #[allow(dead_code)]
    pub fn validate(
        request: &Result<impl OperationRequest, ValidationError>,
    ) -> Result<(), AppError> {
        match request {
            Ok(request) => request.validate().map_err(AppError::from),
            Err(error) => Err(AppError::Validation(error.clone())),
        }
    }
}
