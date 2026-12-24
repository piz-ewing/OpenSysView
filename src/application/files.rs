//! 文件导出/转储/注入/解锁等后台作业请求编排。

use std::path::PathBuf;

use crate::application::error::{AppError, ValidationError};
use crate::application::operation::{
    OperationCompletion, OperationContext, OperationMode, OperationRequest, UiOrigin,
};

#[derive(Clone, Debug)]
pub struct WriteExportFileRequest {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub origin: Option<UiOrigin>,
}

impl WriteExportFileRequest {
    pub fn new(path: PathBuf, bytes: Vec<u8>) -> Self {
        Self {
            path,
            bytes,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for WriteExportFileRequest {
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
        let bytes = self.bytes;
        ctx.runtime.app_mut().spawn_background_file_job(
            crate::app::BackgroundFileKind::Export,
            move || {
                crate::services::atomic_file::atomic_write(&path, &bytes)
                    .map(|()| path.display().to_string())
                    .map_err(|error| AppError::io("write export file", error))
            },
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct ProcessDumpRequest {
    pub pid: u32,
    pub full: bool,
    pub path: PathBuf,
    pub origin: Option<UiOrigin>,
}

impl ProcessDumpRequest {
    pub fn new(pid: u32, full: bool, path: PathBuf) -> Self {
        Self {
            pid,
            full,
            path,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for ProcessDumpRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        if self.path.as_os_str().is_empty() {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        let pid = self.pid;
        let full = self.full;
        let path = self.path;
        ctx.runtime.app_mut().spawn_background_file_job(
            crate::app::BackgroundFileKind::Dump,
            move || {
                crate::windows::process::process_ops::create_dump(pid, full, &path)
                    .map(|()| path.display().to_string())
                    .map_err(|error| AppError::io("create process dump", error))
            },
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct InjectDllRequest {
    pub pid: u32,
    pub path: PathBuf,
    pub origin: Option<UiOrigin>,
}

impl InjectDllRequest {
    pub fn new(pid: u32, path: PathBuf) -> Self {
        Self {
            pid,
            path,
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for InjectDllRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        if self.path.as_os_str().is_empty() {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        let pid = self.pid;
        let path = self.path;
        ctx.runtime.app_mut().spawn_dedicated_background_file_job(
            crate::app::BackgroundFileKind::Inject,
            move || {
                crate::windows::process::process_ops::inject_dll(pid, &path)
                    .map(|()| format!("{} -> {pid}", path.display()))
                    .map_err(|error| AppError::io("inject DLL", error))
            },
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct SectionDumpRequest {
    pub section_path: String,
    pub size: u64,
    pub destination: String,
    pub origin: Option<UiOrigin>,
}

impl SectionDumpRequest {
    pub fn new(section_path: impl Into<String>, size: u64, destination: impl Into<String>) -> Self {
        Self {
            section_path: section_path.into(),
            size,
            destination: destination.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for SectionDumpRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.section_path.trim().is_empty() {
            return Err(ValidationError::MissingField {
                field: "section_path",
            });
        }
        if self.destination.trim().is_empty() {
            return Err(ValidationError::MissingField {
                field: "destination",
            });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        use crate::services::background::{DataJobKey, DataJobValue};
        let section_path = self.section_path;
        let size = self.size;
        let destination_text = self.destination;
        let job_destination = destination_text.clone();
        ctx.runtime.app_mut().submit_data_job(
            DataJobKey::SectionDump,
            move || -> Result<DataJobValue, AppError> {
                use std::io::Write;
                crate::services::atomic_file::atomic_write_with(
                    std::path::Path::new(&job_destination),
                    |file| {
                        let mut offset = 0u64;
                        while offset < size {
                            let chunk = (size - offset).min(1024 * 1024) as usize;
                            let bytes = crate::windows::system::objects::section_read(
                                &section_path,
                                offset,
                                chunk,
                            )
                            .map_err(|error| std::io::Error::other(error.to_string()))?;
                            if bytes.is_empty() {
                                break;
                            }
                            file.write_all(&bytes)?;
                            offset += bytes.len() as u64;
                            if bytes.len() < chunk {
                                break;
                            }
                        }
                        Ok(())
                    },
                )
                .map_err(|error| AppError::io("write section dump", error))?;
                Ok(DataJobValue::SectionDump(job_destination))
            },
            false,
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct ModifyPeIconRequest {
    pub scan_path: String,
    pub ico_path: String,
    pub group: crate::windows::system::pe_resources::ResourceId,
    pub language: u16,
    pub icons: Vec<(u16, u16)>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for ModifyPeIconRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.scan_path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "scan_path" });
        }
        if self.ico_path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "ico_path" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        let scan_path = self.scan_path;
        let ico_path = self.ico_path;
        let group = self.group;
        let language = self.language;
        let icons = self.icons;
        ctx.runtime.app_mut().spawn_background_file_job(
            crate::app::BackgroundFileKind::ModifyIcon,
            move || {
                crate::windows::system::pe_resources::replace_icon_group(
                    &scan_path, &ico_path, &group, language, &icons,
                )
                .map(|()| "icon".to_owned())
                .map_err(AppError::from)
            },
        );
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct UnlockFileRequest {
    pub path: String,
    pub origin: Option<UiOrigin>,
}

impl UnlockFileRequest {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            origin: None,
        }
    }
}

impl OperationRequest for UnlockFileRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.path.trim().is_empty() {
            return Err(ValidationError::MissingField { field: "path" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime.app_mut().queue_file_unlock_job(self.path);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct VerifySignaturesRequest {
    pub pid: u32,
    pub paths: Vec<String>,
    pub single: bool,
    pub origin: Option<UiOrigin>,
}

impl VerifySignaturesRequest {
    pub fn new(pid: u32, paths: Vec<String>, single: bool) -> Self {
        Self {
            pid,
            paths,
            single,
            origin: None,
        }
    }
}

impl OperationRequest for VerifySignaturesRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = ();

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn validate(&self) -> Result<(), ValidationError> {
        if self.pid == 0 {
            return Err(ValidationError::InvalidPid);
        }
        if self.paths.is_empty() {
            return Err(ValidationError::MissingField { field: "paths" });
        }
        Ok(())
    }

    fn execute(self, ctx: &mut OperationContext<'_>) -> Result<OperationCompletion<()>, AppError> {
        ctx.runtime
            .app_mut()
            .submit_signature_verification_job(self.pid, self.paths, self.single);
        Ok(OperationCompletion::Submitted)
    }
}

#[derive(Clone, Debug)]
pub struct OpenTextInNotepadRequest {
    pub pid: u32,
    pub loaded_addr: u64,
    pub content: String,
    pub origin: Option<UiOrigin>,
}

impl OpenTextInNotepadRequest {
    pub fn new(pid: u32, loaded_addr: u64, content: impl Into<String>) -> Self {
        Self {
            pid,
            loaded_addr,
            content: content.into(),
            origin: None,
        }
    }

    pub fn with_origin(mut self, origin: UiOrigin) -> Self {
        self.origin = Some(origin);
        self
    }
}

impl OperationRequest for OpenTextInNotepadRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<Result<String, AppError>>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let wake = ctx.runtime.app_mut().background_wake();
        let pid = self.pid;
        let loaded_addr = self.loaded_addr;
        let content = self.content;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let directory = std::env::temp_dir().join("OpenSysView");
                std::fs::create_dir_all(&directory)
                    .map_err(|error| AppError::io("create memory dump directory", error))?;
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_nanos())
                    .unwrap_or(0);
                let path = directory.join(format!("mem_{}_{:X}_{stamp}.txt", pid, loaded_addr));
                crate::services::atomic_file::atomic_write(&path, content.as_bytes())
                    .map_err(|error| AppError::io("write memory dump", error))?;
                let path_text = path.display().to_string();
                crate::windows::system::desktop::edit_text_file(&path_text)?;
                Ok(path_text)
            },
            wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}

pub struct DumpModulePeRequest {
    pub pid: u32,
    pub base: u64,
    pub layout: usize,
    pub fix_imports: bool,
    pub fix_relocs: bool,
    pub path: std::path::PathBuf,
    pub wake: Option<crate::services::background::Wake>,
    pub origin: Option<UiOrigin>,
}

impl OperationRequest for DumpModulePeRequest {
    const MODE: OperationMode = OperationMode::Async;
    type Output = crate::services::background::OneShot<Result<std::path::PathBuf, AppError>>;

    fn ui_origin(&self) -> Option<UiOrigin> {
        self.origin
    }

    fn execute(
        self,
        _ctx: &mut OperationContext<'_>,
    ) -> Result<OperationCompletion<Self::Output>, AppError> {
        let pid = self.pid;
        let base = self.base;
        let layout = self.layout;
        let fix_imports = self.fix_imports;
        let fix_relocs = self.fix_relocs;
        let path = self.path;
        let job = crate::services::background::OneShot::spawn_wake_optional(
            move || {
                let bytes = crate::windows::process::process_ops::dump_module_pe_with_options(
                    pid,
                    base,
                    layout,
                    fix_imports,
                    fix_relocs,
                )
                .map_err(|error| AppError::io("dump module PE", error))?;
                crate::services::atomic_file::atomic_write(&path, &bytes)
                    .map(|()| path)
                    .map_err(|error| AppError::io("write module PE dump", error))
            },
            self.wake,
        );
        Ok(OperationCompletion::SubmittedWith(job))
    }
}
