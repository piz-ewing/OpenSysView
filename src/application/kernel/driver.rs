//! 内核/驱动动作与驱动控制请求。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub struct KernelActionRequest {
    pub action: crate::windows::kernel::driver_control::KernelAction,
    pub target: String,
    pub origin: Option<UiOrigin>,
}

impl KernelActionRequest {
    pub fn new(
        action: crate::windows::kernel::driver_control::KernelAction,
        target: impl Into<String>,
    ) -> Self {
        Self {
            action,
            target: target.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for KernelActionRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.target.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "target" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::application::kernel::actions::with_kernel_driver(|driver| {
            driver.kernel_action(self.action, &self.target)
        })
        .map_err(AppError::from)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Debug)]
pub struct IoctlRequest {
    pub device: String,
    pub code: u32,
    pub input: Vec<u8>,
    pub output_len: usize,
    pub origin: Option<UiOrigin>,
}

impl IoctlRequest {
    pub fn new(device: impl Into<String>, code: u32, input: Vec<u8>, output_len: usize) -> Self {
        Self {
            device: device.into(),
            code,
            input,
            output_len,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for IoctlRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = crate::windows::kernel::device_io::IoctlOutput;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.device.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "device" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let output = crate::windows::kernel::device_io::send_ioctl(
            self.device.trim(),
            self.code,
            &self.input,
            self.output_len,
        )?;
        Ok(OperationCompletion::Completed(output))
    }
}

#[derive(Clone, Debug)]
pub enum DriverAction {
    WriteRegistry {
        file_path: String,
        service: String,
    },
    DeleteRegistry {
        service: String,
    },
    Load {
        service: String,
    },
    Unload {
        service: String,
    },
    FindServiceForPath {
        path: String,
    },
    UnloadByPath {
        path: String,
    },
    DeleteByPath {
        path: String,
    },
    InstallWdm {
        inf_path: String,
        hardware_id: String,
    },
    InstallExternal {
        exe: String,
        args: String,
        driver_path: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DriverActionOutput {
    Unit,
    Text(String),
    Flag(bool),
}

#[derive(Clone, Debug)]
pub struct DriverActionRequest {
    pub action: DriverAction,
    pub origin: Option<UiOrigin>,
}

impl DriverActionRequest {
    pub fn new(action: DriverAction) -> Self {
        Self {
            action,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for DriverActionRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = DriverActionOutput;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        let missing = |field: &'static str| Err(ValidationError::MissingField { field });
        match &self.action {
            DriverAction::WriteRegistry { file_path, .. } => {
                if file_path.trim().is_empty() {
                    return missing("file_path");
                }
            }
            DriverAction::DeleteRegistry { service }
            | DriverAction::Load { service }
            | DriverAction::Unload { service } => {
                if service.trim().is_empty() {
                    return missing("service");
                }
            }
            DriverAction::FindServiceForPath { path }
            | DriverAction::UnloadByPath { path }
            | DriverAction::DeleteByPath { path } => {
                if path.trim().is_empty() {
                    return missing("path");
                }
            }
            DriverAction::InstallWdm { inf_path, .. } => {
                if inf_path.trim().is_empty() {
                    return missing("inf_path");
                }
            }
            DriverAction::InstallExternal {
                exe, driver_path, ..
            } => {
                if exe.trim().is_empty() {
                    return missing("exe");
                }
                if driver_path.trim().is_empty() {
                    return missing("driver_path");
                }
            }
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        use crate::windows::kernel::drivers as api;
        let output = match self.action {
            DriverAction::WriteRegistry { file_path, service } => {
                DriverActionOutput::Text(api::write_driver_registry(&file_path, &service)?)
            }
            DriverAction::DeleteRegistry { service } => {
                api::delete_driver_registry(&service)?;
                DriverActionOutput::Unit
            }
            DriverAction::Load { service } => {
                api::load_driver(&service)?;
                DriverActionOutput::Unit
            }
            DriverAction::Unload { service } => {
                api::unload_driver(&service)?;
                DriverActionOutput::Unit
            }
            DriverAction::FindServiceForPath { path } => {
                DriverActionOutput::Text(api::find_service_for_driver_path(&path)?)
            }
            DriverAction::UnloadByPath { path } => {
                DriverActionOutput::Text(api::unload_driver_by_path(&path)?)
            }
            DriverAction::DeleteByPath { path } => {
                DriverActionOutput::Text(api::delete_driver_by_path(&path)?)
            }
            DriverAction::InstallWdm {
                inf_path,
                hardware_id,
            } => DriverActionOutput::Flag(api::install_wdm_driver(&inf_path, &hardware_id)?),
            DriverAction::InstallExternal {
                exe,
                args,
                driver_path,
            } => {
                api::install_external_driver(&exe, &args, &driver_path)?;
                DriverActionOutput::Unit
            }
        };
        Ok(OperationCompletion::Completed(output))
    }
}

#[derive(Clone, Debug)]
pub struct NotifyActionRequest {
    pub cells: Vec<String>,
    pub action: crate::windows::kernel::driver_control::NotifyAction,
    pub origin: Option<UiOrigin>,
}

impl NotifyActionRequest {
    pub fn new(
        cells: &[String],
        action: crate::windows::kernel::driver_control::NotifyAction,
    ) -> Self {
        Self {
            cells: cells.to_vec(),
            action,
            origin: None,
        }
    }
}

impl OperationRequest for NotifyActionRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_notify_action_job(&self.cells, self.action);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct RemoveGuiHookRequest {
    pub cells: Vec<String>,
    pub kind: crate::windows::kernel::driver_control::GuiHookKind,
    pub origin: Option<UiOrigin>,
}

impl RemoveGuiHookRequest {
    pub fn new(
        cells: &[String],
        kind: crate::windows::kernel::driver_control::GuiHookKind,
    ) -> Self {
        Self {
            cells: cells.to_vec(),
            kind,
            origin: None,
        }
    }
}

impl OperationRequest for RemoveGuiHookRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_remove_gui_hook_job(&self.cells, self.kind);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct KernelTableSymbolsRequest {
    pub table: crate::services::background::KernelSymbolTable,
    pub address: u64,
    pub path_hint: String,
    pub origin: Option<UiOrigin>,
}

impl KernelTableSymbolsRequest {
    pub fn new(
        table: crate::services::background::KernelSymbolTable,
        address: u64,
        path_hint: impl Into<String>,
    ) -> Self {
        Self {
            table,
            address,
            path_hint: path_hint.into(),
            origin: None,
        }
    }
}

impl OperationRequest for KernelTableSymbolsRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().submit_kernel_table_symbols_job(
            self.table,
            self.address,
            &self.path_hint,
        );
        Ok(OperationCompletion::Submitted)
    }
}
