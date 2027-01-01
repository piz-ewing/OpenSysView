//! MCP 服务控制类 OperationRequest：设置页与 `.mcp` 命令共用。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct StartMcpRequest {
    pub port: Option<u16>,
    pub origin: Option<UiOrigin>,
}

impl StartMcpRequest {
    pub fn new(port: Option<u16>) -> Self {
        Self { port, origin: None }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for StartMcpRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.port == Some(0) {
            return Err(ValidationError::OutOfRange { field: "port" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().start_mcp_service(self.port)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct StopMcpRequest {
    pub origin: Option<UiOrigin>,
}

impl StopMcpRequest {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for StopMcpRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().stop_mcp_service();
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct RegenerateMcpTokenRequest {
    pub origin: Option<UiOrigin>,
}

impl RegenerateMcpTokenRequest {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for RegenerateMcpTokenRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = String;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<String>, AppError> {
        let token = ctx.runtime.app_mut().regenerate_mcp_token()?;
        Ok(OperationCompletion::Completed(token))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SetDangerousWritesRequest {
    pub enabled: bool,
    pub origin: Option<UiOrigin>,
}

impl SetDangerousWritesRequest {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for SetDangerousWritesRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .set_mcp_dangerous_writes(self.enabled)?;
        Ok(OperationCompletion::Completed(()))
    }
}
