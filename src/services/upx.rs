//! 从配置的工具仓库获取 UPX 并执行加壳/脱壳。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use crate::application::error::{AppError, BackgroundError};
use crate::services::background::CancelToken;

const MAX_UPX_RUNTIME: Duration = Duration::from_secs(10 * 60);

fn upx_tool_entry() -> Option<crate::domain::toolrepo::ToolEntry> {
    crate::domain::toolrepo::ToolRepo::embedded()
        .tools
        .iter()
        .find(|entry| {
            entry.name.eq_ignore_ascii_case("upx64") || entry.alias.eq_ignore_ascii_case("upx")
        })
        .cloned()
}

fn existing_upx_path(repo_dir: &str) -> Option<PathBuf> {
    let entry = upx_tool_entry()?;
    let (path, _) = crate::windows::system::desktop::tool_exec_target(&entry, repo_dir)?;
    path.is_file().then_some(path)
}

fn ensure_upx(repo_dir: &str, repo_url: &str, cancel: &CancelToken) -> Result<PathBuf, AppError> {
    if let Some(path) = existing_upx_path(repo_dir) {
        return Ok(path);
    }
    let entry = upx_tool_entry()
        .ok_or_else(|| AppError::backend_other("tool repository has no upx64 entry"))?;
    let download_result = if repo_url.trim().is_empty() {
        Err(AppError::backend_other("tool repository URL is empty"))
    } else {
        let progress_cancel = cancel.clone();
        let progress = Arc::new(
            crate::windows::storage::tool_repo::ToolProgress::new()
                .with_cancel_hook(move || progress_cancel.is_cancelled()),
        );
        crate::windows::storage::tool_repo::download_tool_package(
            repo_url, &entry.uri, repo_dir, &progress,
        )
    };
    match download_result {
        Ok(()) => existing_upx_path(repo_dir)
            .ok_or_else(|| AppError::backend_other("UPX executable is unavailable after download")),
        Err(error) if matches!(error, AppError::Background(BackgroundError::Cancelled)) => {
            Err(error)
        }
        Err(error) => Err(AppError::backend_other(format!(
            "{error}; 离线时请先在工具库安装 upx64"
        ))),
    }
}

const UPX_OUTPUT_LIMIT: usize = 64 * 1024;

fn run_upx_child(
    upx_path: &Path,
    pack: bool,
    source: &Path,
    output: &Path,
    cancel: &CancelToken,
) -> Result<(), AppError> {
    use crate::services::child_process::{ChildExit, PipedChild};
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
    let mut command = Command::new(upx_path);
    if pack {
        command.arg("-9").arg("-f");
    } else {
        command.arg("-d");
    }
    command
        .arg("-q")
        .arg("-o")
        .arg(output)
        .arg(source)
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = PipedChild::spawn(command, UPX_OUTPUT_LIMIT)
        .map_err(|error| AppError::io("run UPX", error))?;
    let status = match child.wait_until(MAX_UPX_RUNTIME, cancel) {
        Ok(ChildExit::Exited(status)) => status,
        Ok(ChildExit::Cancelled) => {
            let _ = std::fs::remove_file(output);
            let _ = child.finish_output();
            return Err(AppError::Background(BackgroundError::Cancelled));
        }
        Ok(ChildExit::TimedOut) => {
            let _ = std::fs::remove_file(output);
            let _ = child.finish_output();
            return Err(AppError::backend_other(
                "UPX operation timed out after 10 minutes",
            ));
        }
        Err(error) => {
            let _ = std::fs::remove_file(output);
            let _ = child.finish_output();
            return Err(AppError::io("wait for UPX", error));
        }
    };
    if cancel.is_cancelled() {
        let _ = std::fs::remove_file(output);
        let _ = child.finish_output();
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    let (stdout, stderr) = child.finish_output();
    if !status.success() {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(AppError::backend_other(format!(
            "UPX failed ({status}): {detail}"
        )));
    }
    if !output.is_file() {
        return Err(AppError::backend_other(
            "UPX reported success but output file was not created",
        ));
    }
    Ok(())
}

/// 在后台从工具仓库获取 UPX（优先复用已安装的 upx64）并执行加壳/脱壳。
pub(crate) fn run_upx_operation(
    pack: bool,
    source: PathBuf,
    output: PathBuf,
    repo_dir: String,
    repo_url: String,
    cancel: CancelToken,
) -> Result<PathBuf, AppError> {
    if cancel.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    if let (Ok(source_canon), Ok(output_canon)) = (source.canonicalize(), output.canonicalize())
        && source_canon == output_canon
    {
        return Err(AppError::backend_other(
            "UPX output path must differ from the source file",
        ));
    }
    let upx_path = ensure_upx(&repo_dir, &repo_url, &cancel)?;
    if cancel.is_cancelled() {
        return Err(AppError::Background(BackgroundError::Cancelled));
    }
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|error| AppError::io("create UPX output directory", error))?;
    }
    if output.exists() {
        std::fs::remove_file(&output)
            .map_err(|error| AppError::io("replace UPX output file", error))?;
    }
    run_upx_child(&upx_path, pack, &source, &output, &cancel)?;
    Ok(output)
}
