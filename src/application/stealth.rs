//! 隐身模式启动请求。

use crate::application::error::AppError;
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug, Default)]
pub struct LaunchHiddenModeRequest {
    pub origin: Option<UiOrigin>,
}

impl LaunchHiddenModeRequest {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for LaunchHiddenModeRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        ctx.runtime.app_mut().start_hidden_mode_launch();
        Ok(OperationCompletion::Submitted)
    }
}
