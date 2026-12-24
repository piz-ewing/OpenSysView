//! 检查 GitHub Release 更新操作。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};
use crate::services::background::OneShot;
use crate::services::update::{LatestRelease, UpdateCheckError};

pub struct CheckUpdateRequest {
    pub origin: Option<UiOrigin>,
}

impl CheckUpdateRequest {
    pub fn new() -> Self {
        Self { origin: None }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for CheckUpdateRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = OneShot<Result<LatestRelease, UpdateCheckError>>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }

    fn execute(
        self,
        ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let wake = ctx.runtime.app_mut().background_wake();
        let job = OneShot::spawn_cancellable_with_wake(
            move |cancel| {
                if cancel.is_cancelled() {
                    return Err(UpdateCheckError::Failed("cancelled".to_owned()));
                }
                let result = crate::services::update::check_latest_release();
                if cancel.is_cancelled() {
                    return Err(UpdateCheckError::Failed("cancelled".to_owned()));
                }
                result
            },
            wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}
