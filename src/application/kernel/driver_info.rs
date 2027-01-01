//! 驱动信息、NDIS 与调试器/插件扫描请求。

use crate::application::error::AppError;
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub struct DriverDispatchSymbolsRequest {
    pub window_id: u64,
    pub address: u64,
    pub driver_path: String,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for DriverDispatchSymbolsRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_driver_dispatch_symbols_job(
            self.window_id,
            self.address,
            &self.driver_path,
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct DriverDispatchActionRequest {
    pub window_id: u64,
    pub function_code: String,
    pub driver: String,
    pub enabled: bool,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for DriverDispatchActionRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_driver_dispatch_action_job(
            self.window_id,
            self.function_code,
            self.driver,
            self.enabled,
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct NdisPropertiesRequest {
    pub window_id: u64,
    pub block_type: String,
    pub block_address: String,
    pub next_block: String,
    pub related: String,
    pub driver_path: String,
    pub status: String,
    pub interface_index: String,
    pub name: String,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for NdisPropertiesRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_ndis_properties_job_fields(
            self.window_id,
            &self.block_type,
            &self.block_address,
            &self.next_block,
            &self.related,
            &self.driver_path,
            &self.status,
            &self.interface_index,
            &self.name,
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct DriverInfoRequest {
    pub window_id: u64,
    pub driver: String,
    pub tab: usize,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for DriverInfoRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_driver_info_job_fields(
            self.window_id,
            self.driver.clone(),
            self.tab,
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct MinifilterOpsRequest {
    pub window_id: u64,
    pub filter_name: String,
    pub filter_object: String,
    pub origin: Option<UiOrigin>,
}

impl MinifilterOpsRequest {
    pub fn new(
        window_id: u64,
        filter_name: impl Into<String>,
        filter_object: impl Into<String>,
    ) -> Self {
        Self {
            window_id,
            filter_name: filter_name.into(),
            filter_object: filter_object.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for MinifilterOpsRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_minifilter_ops_job_fields(
            self.window_id,
            self.filter_name.clone(),
            self.filter_object.clone(),
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct DriverDispatchWeakSymbolsRequest {
    pub window_id: u64,
    pub entries: Vec<(u64, String)>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for DriverDispatchWeakSymbolsRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .schedule_driver_dispatch_weak_symbols_job(self.window_id, self.entries.clone());
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct KernelDebuggerDetectRequest {
    pub kind: usize,
    pub notify_missing: bool,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for KernelDebuggerDetectRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .spawn_debugger_detection_job(self.kind, self.notify_missing);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct KernelPluginScanRequest {
    pub dir: String,
    pub key: String,
    pub source: String,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for KernelPluginScanRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().spawn_plugin_scan_job(
            self.dir.clone(),
            self.key.clone(),
            self.source.clone(),
        );
        Ok(OperationCompletion::Submitted)
    }
}
