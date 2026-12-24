//! 系统检测收集/导出操作编排。

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub struct WriteTextFileRequest {
    pub path: std::path::PathBuf,
    pub content: String,
    pub origin: Option<UiOrigin>,
}

impl WriteTextFileRequest {
    pub fn new(path: std::path::PathBuf, content: impl Into<String>) -> Self {
        Self {
            path,
            content: content.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for WriteTextFileRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.path.as_os_str().is_empty() {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        let path = self.path;
        let content = self.content;
        ctx.runtime.app_mut().spawn_background_file_job(
            crate::app::BackgroundFileKind::Export,
            move || {
                crate::services::atomic_file::atomic_write(&path, content.as_bytes())
                    .map(|()| path.display().to_string())
                    .map_err(|error| AppError::io("write report", error))
            },
        );
        Ok(OperationCompletion::Submitted)
    }
}

pub struct SystemCheckCollectRequest {
    pub selected: Vec<(String, Vec<String>)>,
    pub progress: std::sync::Arc<std::sync::Mutex<crate::services::system::CollectProgress>>,
    pub processes: Option<Vec<crate::domain::process::ProcessNode>>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for SystemCheckCollectRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.selected.is_empty() {
            return Err(ValidationError::MissingField { field: "selected" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::OneShot;
        let app = ctx.runtime.app_mut();
        let wake = app.background_wake();
        let progress_wake = wake.clone();
        let progress = self.progress;
        let processes = self.processes;
        let selected = self.selected;
        app.collect_job = Some(OneShot::spawn_cancellable_with_wake(
            move |cancel| {
                crate::services::system::collect_with_progress(
                    &selected,
                    progress,
                    progress_wake,
                    processes,
                    cancel,
                )
            },
            wake,
        ));
        Ok(OperationCompletion::Submitted)
    }
}

pub struct ModSearchRequest {
    pub kind: usize,
    pub keyword: String,
    pub workers: usize,
    pub progress: std::sync::Arc<crate::windows::system::mod_search::ModSearchProgress>,
    pub wake: Option<crate::services::background::Wake>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for ModSearchRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<Result<Vec<Vec<String>>, AppError>>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let kind = self.kind;
        let keyword = self.keyword;
        let workers = self.workers;
        let progress = self.progress;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || {
                crate::windows::system::mod_search::search(kind, &keyword, workers, &progress)
                    .map_err(Into::into)
            },
            self.wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}
