//! 计划任务管理：通过 Task Scheduler COM 服务枚举与控制任务。

use crate::application::error::BackendError;
use crate::windows::process::process_details::{VersionInfo, version_info_cached};
use crate::windows::{is_microsoft_company, resolve_executable_path};
use cpui::t;
use std::collections::HashMap;
use std::path::Path;
use windows::Win32::Foundation::VARIANT_BOOL;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
use windows::Win32::System::TaskScheduler::{
    IExecAction, IRegisteredTask, ITaskDefinition, ITaskFolder, ITaskService, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, Interface};

pub struct TaskList {
    pub rows: Vec<Vec<String>>,
    pub row_classes: Vec<Option<&'static str>>,
    pub icon_paths: Vec<String>,
    pub use_error_icon: Vec<bool>,
}

struct TaskRecord {
    row: Vec<String>,
    class: Option<&'static str>,
    icon_path: String,
    error_icon: bool,
}

fn open_service() -> Result<ITaskService, BackendError> {
    crate::windows::system::desktop::ensure_com();
    let service: ITaskService =
        unsafe { CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER) }.map_err(
            |error| BackendError::other(format!("CoCreateInstance(TaskScheduler) failed: {error}")),
        )?;
    let empty = VARIANT::default();
    unsafe { service.Connect(&empty, &empty, &empty, &empty) }
        .map_err(|error| BackendError::other(format!("TaskScheduler.Connect failed: {error}")))?;
    Ok(service)
}

fn root_folder(service: &ITaskService) -> Result<ITaskFolder, BackendError> {
    unsafe { service.GetFolder(&BSTR::from("\\")) }
        .map_err(|error| BackendError::other(format!("TaskScheduler.GetFolder failed: {error}")))
}

fn ole_date_text(value: f64) -> String {
    if !value.is_finite() || value <= 0.0 || value > 2_958_465.0 {
        return "-".into();
    }
    let unix_secs = (value - 25_569.0) * 86_400.0;
    if unix_secs <= 0.0 {
        return "-".into();
    }
    let ticks = crate::domain::time::unix_secs_to_filetime_ticks(unix_secs as u64);
    crate::windows::format_local_filetime(ticks)
}

/// Returns `(display_command, resolved_program)` for the first executable action.
fn task_action(definition: &ITaskDefinition) -> (String, String) {
    let actions = match unsafe { definition.Actions() } {
        Ok(actions) => actions,
        Err(error) => {
            log::warn!("无法读取计划任务的动作列表：{error}");
            return ("-".into(), String::new());
        }
    };
    let mut count = 0i32;
    if let Err(error) = unsafe { actions.Count(&mut count) } {
        log::warn!("无法读取计划任务的动作数量：{error}");
        return ("-".into(), String::new());
    }
    for index in 1..=count {
        let action = match unsafe { actions.get_Item(index) } {
            Ok(action) => action,
            Err(error) => {
                log::warn!("无法读取计划任务的动作：{error}");
                continue;
            }
        };
        let Ok(exec) = action.cast::<IExecAction>() else {
            continue;
        };
        let mut path = BSTR::new();
        if let Err(error) = unsafe { exec.Path(&mut path) } {
            log::warn!("无法读取计划任务动作的程序路径：{error}");
            continue;
        }
        let raw_path = path.to_string();
        let raw_path = raw_path.trim();
        if raw_path.is_empty() {
            continue;
        }
        let mut arguments = BSTR::new();
        let args = match unsafe { exec.Arguments(&mut arguments) } {
            Ok(()) => arguments.to_string(),
            Err(error) => {
                log::warn!("无法读取计划任务动作的参数：{error}");
                String::new()
            }
        };
        let args = args.trim();
        let expanded_path = crate::windows::expand_windows_env(raw_path);
        let quoted = if expanded_path.contains(' ') && !expanded_path.starts_with('"') {
            format!("\"{}\"", expanded_path.trim_matches('"'))
        } else {
            expanded_path
        };
        let display = if args.is_empty() {
            quoted
        } else {
            format!("{quoted} {args}")
        };
        return (display, resolve_executable_path(raw_path));
    }
    ("-".into(), String::new())
}

fn task_description(definition: &ITaskDefinition) -> String {
    let Ok(info) = (unsafe { definition.RegistrationInfo() }) else {
        return String::new();
    };
    let mut description = BSTR::new();
    if unsafe { info.Description(&mut description) }.is_ok() {
        description.to_string()
    } else {
        String::new()
    }
}

fn collect_folder(
    folder: &ITaskFolder,
    records: &mut Vec<TaskRecord>,
    depth: usize,
) -> Result<(), BackendError> {
    if depth > 32 {
        return Ok(());
    }
    let tasks = match unsafe { folder.GetTasks(1) } {
        Ok(tasks) => Some(tasks),
        Err(error) => {
            log::warn!("TaskScheduler.GetTasks 失败：{error}；该目录下的计划任务可能未列出");
            None
        }
    };
    if let Some(tasks) = tasks {
        let count = match unsafe { tasks.Count() } {
            Ok(count) => count,
            Err(error) => {
                log::warn!("无法读取计划任务数量：{error}");
                0
            }
        };
        let mut version_cache: HashMap<String, VersionInfo> = HashMap::new();
        let mut folder_records = Vec::new();
        for index in 1..=count {
            let variant = VARIANT::from(index);
            let task = match unsafe { tasks.get_Item(&variant) } {
                Ok(task) => task,
                Err(error) => {
                    log::warn!("无法读取计划任务条目：{error}");
                    continue;
                }
            };
            let name = unsafe { task.Name() }
                .map(|value| value.to_string())
                .unwrap_or_else(|error| {
                    log::warn!("无法读取计划任务的名称：{error}");
                    format!("task-{index}")
                });
            let path = unsafe { task.Path() }
                .map(|value| value.to_string())
                .unwrap_or_else(|error| {
                    log::warn!("无法读取计划任务的路径：{error}");
                    String::new()
                });
            if name.is_empty() || path.is_empty() {
                continue;
            }
            let definition = match unsafe { task.Definition() } {
                Ok(definition) => Some(definition),
                Err(error) => {
                    log::warn!("无法读取计划任务的定义：{error}；该任务将被跳过");
                    None
                }
            };
            let description = definition
                .as_ref()
                .map(task_description)
                .unwrap_or_default();
            let last_run = unsafe { task.LastRunTime() }.unwrap_or(0.0);
            let next_run = unsafe { task.NextRunTime() }.unwrap_or(0.0);
            let (command, program) = definition
                .as_ref()
                .map(task_action)
                .unwrap_or_else(|| ("-".into(), String::new()));
            // Match the task list: only entries with an executable action are shown.
            if program.is_empty() {
                continue;
            }
            let enabled = unsafe { task.Enabled() }
                .map(|value| value.0 != 0)
                .unwrap_or(true);
            let missing = !program.is_empty() && !Path::new(&program).is_file();
            let exists = !program.is_empty() && !missing;
            let info = if exists {
                version_info_cached(&mut version_cache, &program).clone()
            } else {
                VersionInfo::default()
            };
            let company = if exists { info.company } else { String::new() };
            let version = if exists { info.version } else { String::new() };
            let file_description = if missing {
                t!("file_not_found_marker").to_string()
            } else if exists {
                info.description
            } else {
                String::new()
            };
            let class = if !enabled {
                Some("row-gray")
            } else if missing {
                Some("row-red")
            } else if exists && !is_microsoft_company(&company) {
                Some("row-yellow")
            } else {
                None
            };
            folder_records.push(TaskRecord {
                row: vec![
                    path,
                    description,
                    ole_date_text(last_run),
                    ole_date_text(next_run),
                    command,
                    company,
                    version,
                    file_description,
                ],
                class,
                icon_path: if exists { program } else { String::new() },
                error_icon: missing,
            });
        }
        folder_records.sort_by_cached_key(|record| {
            record
                .row
                .first()
                .map(|value| value.to_lowercase())
                .unwrap_or_default()
        });
        records.extend(folder_records);
    }
    match unsafe { folder.GetFolders(0) } {
        Ok(folders) => {
            let count = match unsafe { folders.Count() } {
                Ok(count) => count,
                Err(error) => {
                    log::warn!("无法读取计划任务子目录数量：{error}");
                    0
                }
            };
            let mut children: Vec<(String, ITaskFolder)> = Vec::new();
            for index in 1..=count {
                let variant = VARIANT::from(index);
                match unsafe { folders.get_Item(&variant) } {
                    Ok(child) => {
                        let path = unsafe { child.Path() }
                            .map(|value| value.to_string())
                            .unwrap_or_default()
                            .to_lowercase();
                        children.push((path, child));
                    }
                    Err(error) => {
                        log::warn!("无法读取计划任务子目录：{error}");
                    }
                }
            }
            children.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, child) in children {
                if let Err(error) = collect_folder(&child, records, depth + 1) {
                    log::warn!("无法读取计划任务子目录：{error}");
                }
            }
        }
        Err(error) => {
            log::warn!("TaskScheduler.GetFolders 失败：{error}；子目录中的计划任务可能未列出");
        }
    }
    Ok(())
}

pub fn task_list() -> Result<TaskList, BackendError> {
    let service = open_service()?;
    let root = root_folder(&service)?;
    let mut records = Vec::new();
    collect_folder(&root, &mut records, 0)?;
    let mut list = TaskList {
        rows: Vec::with_capacity(records.len()),
        row_classes: Vec::with_capacity(records.len()),
        icon_paths: Vec::with_capacity(records.len()),
        use_error_icon: Vec::with_capacity(records.len()),
    };
    for record in records {
        list.rows.push(record.row);
        list.row_classes.push(record.class);
        list.icon_paths.push(record.icon_path);
        list.use_error_icon.push(record.error_icon);
    }
    Ok(list)
}

fn get_task(path: &str) -> Result<IRegisteredTask, BackendError> {
    let service = open_service()?;
    let root = root_folder(&service)?;
    unsafe { root.GetTask(&BSTR::from(path)) }
        .map_err(|error| BackendError::other(format!("TaskScheduler.GetTask failed: {error}")))
}

pub fn run_task(path: &str) -> Result<(), BackendError> {
    let task = get_task(path)?;
    let params = VARIANT::default();
    unsafe { task.Run(&params) }
        .map(|_| ())
        .map_err(|error| BackendError::other(format!("Run task failed: {error}")))
}

pub fn stop_task(path: &str) -> Result<(), BackendError> {
    let task = get_task(path)?;
    unsafe { task.Stop(0) }
        .map_err(|error| BackendError::other(format!("Stop task failed: {error}")))
}

pub fn restart_task(path: &str) -> Result<(), BackendError> {
    let task = get_task(path)?;
    if let Err(error) = unsafe { task.Stop(0) } {
        log::warn!("重启计划任务前停止任务失败：{error}；仍将尝试启动任务");
    }
    let params = VARIANT::default();
    unsafe { task.Run(&params) }
        .map(|_| ())
        .map_err(|error| BackendError::other(format!("Restart task failed: {error}")))
}

pub fn set_task_enabled(path: &str, enabled: bool) -> Result<(), BackendError> {
    let task = get_task(path)?;
    let value = VARIANT_BOOL(if enabled { -1 } else { 0 });
    unsafe { task.SetEnabled(value) }
        .map_err(|error| BackendError::other(format!("SetEnabled failed: {error}")))
}

pub fn delete_task(path: &str) -> Result<(), BackendError> {
    let service = open_service()?;
    let root = root_folder(&service)?;
    unsafe { root.DeleteTask(&BSTR::from(path), 0) }
        .map_err(|error| BackendError::other(format!("DeleteTask failed: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::TaskScheduler::{
        TASK_CREATE_OR_UPDATE, TASK_LOGON_INTERACTIVE_TOKEN,
    };

    struct SelfTestTask {
        path: String,
        cleanup: bool,
    }

    impl Drop for SelfTestTask {
        fn drop(&mut self) {
            if self.cleanup {
                let _ = delete_task(&self.path);
            }
        }
    }

    #[test]
    #[ignore = "creates and runs a real Task Scheduler entry; run explicitly in a controlled environment"]
    fn scheduled_task_operations_self_test() {
        let name = format!("OpenSysViewTaskSelfTest_{}", std::process::id());
        let path = format!("\\{name}");
        let _ = delete_task(&path);
        let service = open_service().expect("open task service");
        let root = root_folder(&service).expect("root task folder");
        let xml = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>OpenSysView scheduled task self-test</Description>
  </RegistrationInfo>
  <Triggers />
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>Parallel</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>C:\Windows\System32\ping.exe</Command>
      <Arguments>-n 30 127.0.0.1</Arguments>
    </Exec>
  </Actions>
</Task>"#;
        let empty = VARIANT::default();
        let _registered = unsafe {
            root.RegisterTask(
                &BSTR::from(name.as_str()),
                &BSTR::from(xml),
                TASK_CREATE_OR_UPDATE.0,
                &empty,
                &empty,
                TASK_LOGON_INTERACTIVE_TOKEN,
                &empty,
            )
        }
        .expect("register self-test task");
        let mut guard = SelfTestTask {
            path: path.clone(),
            cleanup: true,
        };

        let find_task = || {
            let list = task_list().expect("list tasks");
            let index = list
                .rows
                .iter()
                .position(|row| row.first().map(String::as_str) == Some(path.as_str()))
                .expect("self-test task listed");
            (list, index)
        };
        let (list, index) = find_task();
        assert_ne!(list.row_classes[index], Some("row-gray"));

        set_task_enabled(&path, false).expect("disable task");
        let (list, index) = find_task();
        assert_eq!(list.row_classes[index], Some("row-gray"));
        assert!(!list.use_error_icon[index]);

        set_task_enabled(&path, true).expect("enable task");
        let (list, index) = find_task();
        assert_ne!(list.row_classes[index], Some("row-gray"));
        assert!(!list.use_error_icon[index]);

        run_task(&path).expect("run task");
        std::thread::sleep(std::time::Duration::from_millis(300));
        stop_task(&path).expect("stop task");
        restart_task(&path).expect("restart task");
        std::thread::sleep(std::time::Duration::from_millis(300));
        stop_task(&path).expect("stop restarted task");

        delete_task(&path).expect("delete task");
        let list = task_list().expect("list tasks after delete");
        assert!(
            !list
                .rows
                .iter()
                .any(|row| row.first().map(String::as_str) == Some(path.as_str()))
        );
        guard.cleanup = false;
    }
}
