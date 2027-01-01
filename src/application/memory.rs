//! 内存操作请求编排。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Copy, Debug)]
pub struct MemoryProtectRequest {
    pub pid: u32,
    pub address: u64,
    pub size: u64,
    pub new_protect: u32,
    pub origin: Option<UiOrigin>,
}

impl MemoryProtectRequest {
    pub fn new(pid: u32, address: u64, size: u64, new_protect: u32) -> Self {
        Self {
            pid,
            address,
            size,
            new_protect,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for MemoryProtectRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        if self.size == 0 {
            return Err(ValidationError::OutOfRange { field: "size" });
        }
        Ok(())
    }

    fn execute(self, _ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        crate::windows::process::process_details::set_memory_protection(
            self.pid,
            self.address,
            self.size,
            self.new_protect,
        )?;
        Ok(OperationCompletion::Completed(()))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ReadProcessMemoryRequest {
    pub pid: u32,
    pub address: u64,
    pub size: u64,
    pub origin: Option<UiOrigin>,
}

impl ReadProcessMemoryRequest {
    pub fn new(pid: u32, address: u64, size: u64) -> Self {
        Self {
            pid,
            address,
            size,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ReadProcessMemoryRequest {
    const MODE: OperationMode = OperationMode::Sync;
    type Output = Vec<u8>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        if self.size == 0 {
            return Err(ValidationError::OutOfRange { field: "size" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Vec<u8>>, AppError> {
        let size = usize::try_from(self.size)
            .map_err(|_| ValidationError::OutOfRange { field: "size" })?;
        let bytes =
            crate::windows::kernel::sys_ops::read_process_memory(self.pid, self.address, size)?;
        Ok(OperationCompletion::Completed(bytes))
    }
}

#[derive(Clone, Debug)]
pub struct RunMemorySearchRequest {
    pub request: crate::windows::memory::memory_search::MemorySearchRequest,
    pub origin: Option<UiOrigin>,
}

impl RunMemorySearchRequest {
    pub fn new(request: crate::windows::memory::memory_search::MemorySearchRequest) -> Self {
        Self {
            request,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for RunMemorySearchRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        let app = ctx.runtime.app_mut();
        app.k_search_running = true;
        app.k_search_status = cpui::t!("searching").to_string();
        let request = self.request;
        app.submit_cancellable_data_job(
            crate::services::background::DataJobKey::MemSearch,
            move |cancel| {
                crate::windows::memory::memory_search::search_memory_cancellable(request, &cancel)
                    .map(crate::services::background::DataJobValue::MemSearch)
            },
            true,
        );
        Ok(OperationCompletion::Submitted)
    }
}

pub struct MemoryReadJobRequest {
    pub backend: std::sync::Arc<dyn crate::windows::memory::memory_backend::MemoryBackend>,
    pub addr: u64,
    pub size: usize,
    pub wake: Option<crate::services::background::Wake>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for MemoryReadJobRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<
        Result<crate::windows::memory::memory_backend::MemReadData, AppError>,
    >;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.size == 0 {
            return Err(ValidationError::OutOfRange { field: "size" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        self.backend.validate()?;
        let backend = self.backend;
        let addr = self.addr;
        let size = self.size;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || backend.read(addr, size),
            self.wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}

pub struct MemoryBytesReadJobRequest {
    pub backend: std::sync::Arc<dyn crate::windows::memory::memory_backend::MemoryBackend>,
    pub addr: u64,
    pub size: usize,
    pub wake: Option<crate::services::background::Wake>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for MemoryBytesReadJobRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<Result<Vec<u8>, AppError>>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.size == 0 {
            return Err(ValidationError::OutOfRange { field: "size" });
        }
        Ok(())
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        self.backend.validate()?;
        let backend = self.backend;
        let addr = self.addr;
        let size = self.size;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || backend.read(addr, size).map(|data| data.bytes),
            self.wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}

pub struct MemoryWriteJobRequest {
    pub backend: std::sync::Arc<dyn crate::windows::memory::memory_backend::MemoryBackend>,
    pub addr: u64,
    pub payload: Vec<u8>,
    pub read_size: usize,
    pub wake: Option<crate::services::background::Wake>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for MemoryWriteJobRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<
        crate::windows::memory::memory_backend::MemWriteOutcome,
    >;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        self.backend.validate()?;
        use crate::windows::memory::memory_backend::MemWriteOutcome;
        let backend = self.backend;
        let addr = self.addr;
        let payload = self.payload;
        let read_size = self.read_size;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || match backend.write(addr, &payload) {
                Ok(written) if written == payload.len() => {
                    let read = backend.read(addr, read_size);
                    MemWriteOutcome::Success { read }
                }
                Ok(written) => MemWriteOutcome::Partial { written },
                Err(error) => MemWriteOutcome::Failed {
                    warn: backend.permission_warn(&error),
                    error,
                },
            },
            self.wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}

pub struct MemoryDumpSaveJobRequest {
    pub path: std::path::PathBuf,
    pub bytes: Vec<u8>,
    pub wake: Option<crate::services::background::Wake>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for MemoryDumpSaveJobRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<Result<(), AppError>>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let path = self.path;
        let bytes = self.bytes;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || {
                crate::services::atomic_file::atomic_write(&path, &bytes)
                    .map_err(|error| AppError::io("write dump", error))
            },
            self.wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}

#[derive(Clone, Debug)]
pub struct MemRwSymbolsRequest {
    pub pid: u32,
    pub addr: u64,
    pub addresses: Vec<u64>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for MemRwSymbolsRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_memrw_symbols_job(self.pid, self.addr, self.addresses.clone());
        Ok(OperationCompletion::Submitted)
    }
}
