//! 进程句柄操作请求编排。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

fn validate_pid(pid: u32) -> Result<(), ValidationError> {
    if pid == 0 {
        return Err(ValidationError::InvalidPid);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct CloseHandleRequest {
    pub pid: u32,
    pub handle: u64,
    pub origin: Option<UiOrigin>,
}

impl CloseHandleRequest {
    pub fn new(pid: u32, handle: u64) -> Self {
        Self {
            pid,
            handle,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for CloseHandleRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        validate_pid(self.pid)
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::process::process_handles::close_handle(self.pid, self.handle)?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DuplicateHandleRequest {
    pub pid: u32,
    pub handle: u64,
    pub origin: Option<UiOrigin>,
}

impl DuplicateHandleRequest {
    pub fn new(pid: u32, handle: u64) -> Self {
        Self {
            pid,
            handle,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for DuplicateHandleRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = crate::windows::Handle;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        validate_pid(self.pid)
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let handle =
            crate::windows::process::process_handles::duplicate_handle(self.pid, self.handle)?;
        Ok(OperationCompletion::Completed(handle))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SetHandleAccessRequest {
    pub pid: u32,
    pub handle: u64,
    pub access: u32,
    pub origin: Option<UiOrigin>,
}

impl SetHandleAccessRequest {
    pub fn new(pid: u32, handle: u64, access: u32) -> Self {
        Self {
            pid,
            handle,
            access,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for SetHandleAccessRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = u64;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        validate_pid(self.pid)
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<u64>, AppError> {
        let handle = crate::windows::process::process_handles::set_handle_access(
            self.pid,
            self.handle,
            self.access,
        )?;
        Ok(OperationCompletion::Completed(handle))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ReadFileHandleRequest {
    pub pid: u32,
    pub handle: u64,
    pub origin: Option<UiOrigin>,
}

impl ReadFileHandleRequest {
    pub fn new(pid: u32, handle: u64) -> Self {
        Self {
            pid,
            handle,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ReadFileHandleRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = Vec<u8>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        validate_pid(self.pid)
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Vec<u8>>, AppError> {
        let bytes =
            crate::windows::process::process_handles::read_file_handle(self.pid, self.handle)?;
        Ok(OperationCompletion::Completed(bytes))
    }
}
