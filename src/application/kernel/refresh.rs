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

