//! 全局控制台命令解析与异步输出。

use cpui::t;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::System::Diagnostics::Debug::{
    FORMAT_MESSAGE_FROM_SYSTEM, FORMAT_MESSAGE_IGNORE_INSERTS, FormatMessageW,
};
use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

use crate::app::{App, ConsoleJob, ConsoleLineFilter};
use crate::application::error::AppError;
use crate::application::presenter::{format_message, present_error};
use crate::domain::process::ProcessNode;
use crate::domain::process_details::ProcessDetailsScope;
use crate::services::background::{CancelToken, OneShot, OneShotPoll};
use crate::services::logs;
use crate::windows::memory::memory_backend::{MemoryBackendKind, create_memory_backend};
use crate::windows::process::process_details::{query_memory_cancellable, query_scoped};
use crate::windows::system::gui;

const CONSOLE_CAPACITY: usize = 5000;
const MAX_CONSOLE_READ: usize = 1024 * 1024;
const MAX_CONSOLE_JOBS: usize = 8;
const CONSOLE_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const CONSOLE_COMMAND_OUTPUT_LIMIT: usize = 256 * 1024;
const CONSOLE_COMMAND_LINE_LIMIT: usize = 2000;

impl App {
    pub(super) fn push_console_line(&mut self, line: String) {
        self.console_output.push(line);
        if self.console_output.len() > CONSOLE_CAPACITY {
            let overflow = self.console_output.len() - CONSOLE_CAPACITY;
            self.console_output.drain(..overflow);
        }
    }

    pub(super) fn push_console_lines(&mut self, lines: impl IntoIterator<Item = String>) {
        self.console_output.extend(lines);
        if self.console_output.len() > CONSOLE_CAPACITY {
            let overflow = self.console_output.len() - CONSOLE_CAPACITY;
            self.console_output.drain(..overflow);
        }
    }

    fn spawn_console_job(
        &mut self,
        task: impl FnOnce(CancelToken) -> Result<Vec<String>, AppError> + Send + 'static,
    ) {
        if self.console_jobs.len() >= MAX_CONSOLE_JOBS {
            self.push_console_line(t!("console_too_many_commands").to_string());
            return;
        }
        let filters = self.console_pending_filters.clone();
        let wake = self.background_wake();
        let job = OneShot::spawn_dedicated_cancellable_with_wake("opensysview-console", task, wake);
        self.console_jobs.push(ConsoleJob { job, filters });
    }

    pub(crate) fn poll_console_jobs(&mut self) {
        let mut index = 0;
        while index < self.console_jobs.len() {
            let poll = self.console_jobs[index].job.poll();
            match poll {
                OneShotPoll::Pending => index += 1,
                OneShotPoll::Ready(Ok(lines)) => {
                    let job = self.console_jobs.remove(index);
                    let lines = apply_console_line_filters(lines, &job.filters);
                    self.push_console_lines(lines);
                }
                OneShotPoll::Ready(Err(error)) => {
                    let job = self.console_jobs.remove(index);
                    let detail = format_message(&present_error(&error));
                    let lines = apply_console_line_filters(
                        vec![format!("{}: {detail}", t!("console_command_failed"))],
                        &job.filters,
                    );
                    self.push_console_lines(lines);
                }
                OneShotPoll::Failed => {
                    let job = self.console_jobs.remove(index);
                    let lines = apply_console_line_filters(
                        vec![t!("console_background_failed").to_string()],
                        &job.filters,
                    );
                    self.push_console_lines(lines);
                }
            }
        }
    }

    pub(super) fn run_console(&mut self, input: &str) {
        let command = input.trim().to_owned();
        if command.is_empty() {
            return;
        }
        crate::ui::controls::command_history::remember_command(&mut self.console_history, &command);
        self.console_hist_idx = None;
        self.push_console_line(format!("> {command}"));

        let (command_line, filters) = match parse_grep_pipeline(&command) {
            Ok(parsed) => parsed,
            Err(detail) => {
                self.push_console_line(format!("{}: {detail}", t!("console_command_failed")));
                return;
            }
        };
        let command_line = command_line.trim();
        let (head, rest) = command_line
            .split_once(char::is_whitespace)
            .map(|(head, rest)| (head, rest.trim()))
            .unwrap_or((command_line, ""));
        let name = head.trim_start_matches('.').to_ascii_lowercase();
        let output_start = self.console_output.len();
        self.console_pending_filters = filters.clone();
        match name.as_str() {
            "help" => self.console_help(rest),
            "cls" => {
                self.console_output.clear();
                self.push_console_line(format!("> {command}"));
            }
            "history" => self.console_history_cmd(rest),
            "ps" => self.console_ps(rest),
            "pstree" => self.console_pstree(rest),
            "ts" => self.console_ts(rest),
            "err" => self.console_err(rest),
            "fmt" => self.console_fmt(rest),
            "msg" => self.console_msg(rest),
            "wnd" => self.console_wnd(rest),
            "mm" => self.console_mm(rest),
            "fs" => self.console_fs(rest),
            "mcp" => self.console_mcp(rest),
            "cmd" => self.console_cmd(rest),
            "pwsh" | "powershell" => self.console_pwsh(rest),
            "start" => self.console_start(rest),
            "restart" => {
                self.push_console_line(t!("restarting_app").to_string());
                self.start_appearance_restart();
            }
            "exit" => {
                self.quit_requested = true;
            }
            _ => self.push_console_line(format!(
                "{}: {command}, {}",
                t!("unknown_command"),
                t!("type_help_for_help")
            )),
        }
        self.console_pending_filters.clear();
        if !filters.is_empty() && name != "cls" && self.console_output.len() >= output_start {
            let lines: Vec<String> = self.console_output.drain(output_start..).collect();
            let filtered = apply_console_line_filters(lines, &filters);
            self.push_console_lines(filtered);
        }
    }

    fn console_help(&mut self, filter: &str) {
        const COMMANDS: [(&str, &str); 20] = [
            (".help", "console_cmd_help"),
            (".cls", "console_cmd_cls"),
            (".history", "console_cmd_history"),
            (".ps", "console_cmd_ps"),
            (".pstree", "console_cmd_pstree"),
            (".ts", "console_cmd_ts"),
            (".err", "console_cmd_err"),
            (".fmt", "console_cmd_fmt"),
            (".msg", "console_cmd_msg"),
            (".wnd", "console_cmd_wnd"),
            (".cmd", "console_cmd_cmd"),
            (".pwsh", "console_cmd_pwsh"),
            (".start", "console_cmd_start"),
            (".mm", "console_cmd_mm"),
            (".fs", "console_cmd_fs"),
            (".mcp", "console_cmd_mcp"),
            (".restart", "console_cmd_restart"),
            (".exit", "console_cmd_exit"),
            (".help <cmd>", "console_cmd_help_filter"),
            ("| grep", "console_cmd_grep"),
        ];
        let filter = filter.trim().to_ascii_lowercase();
        let mut lines = vec![t!("console_help_title").to_string()];
        for (command, key) in COMMANDS {
            let desc = t!(key).to_string();
            if filter.is_empty()
                || command.to_ascii_lowercase().contains(&filter)
                || desc.to_ascii_lowercase().contains(&filter)
            {
                lines.push(format!("  {command:<12} {desc}"));
            }
        }
        if lines.len() == 1 {
            lines.push(t!("console_no_match").to_string());
        }
        self.push_console_lines(lines);
    }

    fn console_history_cmd(&mut self, filter: &str) {
        let filter = filter.trim().to_ascii_lowercase();
        let history = self.console_history.clone();
        let mut lines = Vec::new();
        for (index, entry) in history.iter().enumerate() {
            if filter.is_empty() || entry.to_ascii_lowercase().contains(&filter) {
                lines.push(format!("{:>4}  {entry}", index + 1));
            }
        }
        self.push_console_lines(lines);
    }

    fn console_pstree(&mut self, arg: &str) {
        fn walk(nodes: &[ProcessNode], depth: usize, out: &mut Vec<String>) {
            for node in nodes {
                out.push(format!(
                    "{}{} ({})",
                    "  ".repeat(depth),
                    process_display_name(node),
                    node.pid
                ));
                walk(&node.children, depth + 1, out);
            }
        }
        fn find<'a>(nodes: &'a [ProcessNode], pid: u32) -> Option<&'a ProcessNode> {
            for node in nodes {
                if node.pid.parse::<u32>().ok() == Some(pid) {
                    return Some(node);
                }
                if let Some(found) = find(&node.children, pid) {
                    return Some(found);
                }
            }
            None
        }
        let mut lines = Vec::new();
        if arg.is_empty() {
            walk(&self.processes, 0, &mut lines);
        } else if let Some(pid) = parse_number(arg, 10) {
            let pid = pid as u32;
            if let Some(node) = find(&self.processes, pid) {
                walk(std::slice::from_ref(node), 0, &mut lines);
            } else {
                lines.push(format!("{}: {pid}", t!("console_process_not_found")));
            }
        } else {
            lines.push(format!("{}: {arg}", t!("console_invalid_number")));
        }
        self.push_console_lines(lines);
    }

    fn console_ts(&mut self, arg: &str) {
        let arg = arg.trim();
        let values: Vec<Option<u64>> = if arg.is_empty() {
            vec![Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0),
            )]
        } else {
            arg.split('/')
                .map(str::trim)
                .filter(|token| !token.is_empty())
                .map(|token| parse_number(token, 10))
                .collect()
        };
        let mut lines = Vec::new();
        for value in values {
            let Some(seconds) = value else {
                lines.push(format!("{}: {arg}", t!("console_invalid_number")));
                continue;
            };
            let ticks = crate::domain::time::unix_secs_to_filetime_ticks(seconds);
            let local = crate::windows::format_local_filetime(ticks);
            lines.push(format!("0x{seconds:X} / 0n{seconds} => {local}"));
        }
        self.push_console_lines(lines);
    }

    fn console_fmt(&mut self, arg: &str) {
        let arg = arg.trim();
        if arg.is_empty() {
            self.push_console_line(format!("{}: .fmt <value>", t!("console_command_failed")));
            return;
        }
        let mut lines = Vec::new();
        for token in arg
            .split('/')
            .map(str::trim)
            .filter(|token| !token.is_empty())
        {
            let Some(value) = parse_number(token, 16) else {
                lines.push(format!("{}: {token}", t!("console_invalid_number")));
                continue;
            };
            lines.push(format!(
                "Hex: 0x{value:X}   Dec: 0n{value}   Oct: 0t{value:o}   Bin: 0y{value:b}"
            ));
        }
        self.push_console_lines(lines);
    }

    fn console_msg(&mut self, arg: &str) {
        let mut name_filter: Option<String> = None;
        let mut id_filter: Option<u32> = None;
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        let mut index = 0;
        while index < tokens.len() {
            match tokens[index] {
                "-name" => {
                    index += 1;
                    let Some(value) = tokens.get(index) else {
                        self.push_console_line(format!("{}: -name", t!("console_missing_arg")));
                        return;
                    };
                    name_filter = Some(value.to_ascii_lowercase());
                }
                "-id" => {
                    index += 1;
                    let Some(value) = tokens.get(index) else {
                        self.push_console_line(format!("{}: -id", t!("console_missing_arg")));
                        return;
                    };
                    let Some(parsed) = parse_number(value, 10) else {
                        self.push_console_line(format!(
                            "{}: {value}",
                            t!("console_invalid_number")
                        ));
                        return;
                    };
                    id_filter = Some(parsed as u32);
                }
                other => {
                    self.push_console_line(format!("{}: {other}", t!("console_invalid_option")));
                    return;
                }
            }
            index += 1;
        }
        let rows = self.data.extras.ck_msgid.clone();
        let mut lines = Vec::new();
        for row in rows.iter() {
            let id_text = row.first().map(String::as_str).unwrap_or("");
            let name = row.get(1).map(String::as_str).unwrap_or("");
            let desc = row.get(2).map(String::as_str).unwrap_or("");
            if let Some(filter) = &name_filter
                && !name.to_ascii_lowercase().contains(filter)
                && !desc.to_ascii_lowercase().contains(filter)
            {
                continue;
            }
            if let Some(filter) = id_filter {
                let row_id = row
                    .first()
                    .and_then(|value| parse_number(value, 16))
                    .unwrap_or(u64::MAX);
                if row_id != u64::from(filter) {
                    continue;
                }
            }
            lines.push(format!("{:<10} {:<28} {desc}", id_text, name));
        }
        if lines.is_empty() {
            lines.push(t!("console_no_match").to_string());
        }
        self.push_console_lines(lines);
    }

    fn console_wnd(&mut self, arg: &str) {
        let mut title_filter: Option<String> = None;
        let mut class_filter: Option<String> = None;
        let mut hwnd_filter: Option<u64> = None;
        let mut pid_filter: Option<u32> = None;
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        let mut index = 0;
        while index < tokens.len() {
            let option = tokens[index];
            let Some(value) = tokens.get(index + 1) else {
                self.push_console_line(format!("{}: {option}", t!("console_missing_arg")));
                return;
            };
            match option {
                "-title" => title_filter = Some(value.to_ascii_lowercase()),
                "-class" => class_filter = Some(value.to_ascii_lowercase()),
                "-hwnd" => {
                    let Some(parsed) = parse_number(value, 16) else {
                        self.push_console_line(format!(
                            "{}: {value}",
                            t!("console_invalid_number")
                        ));
                        return;
                    };
                    hwnd_filter = Some(parsed);
                }
                "-pid" => {
                    let Some(parsed) = parse_number(value, 10) else {
                        self.push_console_line(format!(
                            "{}: {value}",
                            t!("console_invalid_number")
                        ));
                        return;
                    };
                    pid_filter = Some(parsed as u32);
                }
                other => {
                    self.push_console_line(format!("{}: {other}", t!("console_invalid_option")));
                    return;
                }
            }
            index += 2;
        }
        let rows = gui::windows();
        let mut lines = vec![format!(
            "{:<10} {:<8} {:<24} {:<28} {}",
            "HWND", "PID", "Class", "Title", "Path"
        )];
        for row in rows {
            if row.len() < 9 {
                continue;
            }
            let hwnd = parse_number(&row[0], 16).unwrap_or(0);
            let title = &row[1];
            let class = &row[2];
            let pid = row[6].parse::<u32>().unwrap_or(0);
            if let Some(filter) = &title_filter
                && !title.to_ascii_lowercase().contains(filter)
            {
                continue;
            }
            if let Some(filter) = &class_filter
                && !class.to_ascii_lowercase().contains(filter)
            {
                continue;
            }
            if let Some(filter) = hwnd_filter
                && hwnd != filter
            {
                continue;
            }
            if let Some(filter) = pid_filter
                && pid != filter
            {
                continue;
            }
            lines.push(format!(
                "{:<10} {:<8} {:<24} {:<28} {}",
                row[0], pid, class, title, row[8]
            ));
        }
        if lines.len() == 1 {
            lines.push(t!("console_no_match").to_string());
        }
        self.push_console_lines(lines);
    }

    fn console_err(&mut self, arg: &str) {
        let arg = arg.trim();
        if arg.is_empty() {
            let errors: Vec<String> = logs::snapshot()
                .into_iter()
                .filter(|line| line.contains("ERROR"))
                .rev()
                .take(20)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if errors.is_empty() {
                self.push_console_line(t!("recent_errors_none").to_string());
            } else {
                self.push_console_lines(errors);
            }
            return;
        }
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        if tokens.first() == Some(&"-s") {
            let Some(raw) = tokens.get(1) else {
                self.push_console_line(format!("{}: -s", t!("console_missing_arg")));
                return;
            };
            let Some(status) = parse_number(raw, 16) else {
                self.push_console_line(format!("{}: {raw}", t!("console_invalid_number")));
                return;
            };
            let wanted = status as u32;
            let rows = self.data.extras.ck_ntstatus.clone();
            let mut found = None;
            for row in rows.iter() {
                if let Some(id) = row.first().and_then(|value| parse_number(value, 16))
                    && id as u32 == wanted
                {
                    found = Some(row.join("  "));
                    break;
                }
            }
            match found {
                Some(line) => self.push_console_line(line),
                None => {
                    self.push_console_line(format!("0x{wanted:08X}: {}", t!("unknown_error_code")))
                }
            }
            return;
        }
        let Some(code) = parse_number(tokens[0], 10) else {
            self.push_console_line(format!("{}: {}", t!("console_invalid_number"), tokens[0]));
            return;
        };
        let code = code as u32;
        let message = format_win32_message(code);
        self.push_console_line(format!("{code}: {message}"));
    }

    fn console_ps(&mut self, arg: &str) {
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        let mut name_filter: Option<String> = None;
        let mut path_filter: Option<String> = None;
        let mut pid_filter: Option<Vec<u32>> = None;
        let mut restart = false;
        let mut kill = false;
        let mut mods_pid: Option<u32> = None;
        let mut inject: Option<(u32, String)> = None;
        let mut index = 0;
        while index < tokens.len() {
            match tokens[index] {
                "-name" => {
                    let Some(value) = tokens.get(index + 1) else {
                        self.console_ps_usage(format!("{}: -name", t!("console_missing_arg")));
                        return;
                    };
                    name_filter = Some(value.to_ascii_lowercase());
                    index += 1;
                }
                "-path" => {
                    let Some(value) = tokens.get(index + 1) else {
                        self.console_ps_usage(format!("{}: -path", t!("console_missing_arg")));
                        return;
                    };
                    path_filter = Some(value.to_ascii_lowercase());
                    index += 1;
                }
                "-pid" => {
                    let Some(value) = tokens.get(index + 1) else {
                        self.console_ps_usage(format!("{}: -pid", t!("console_missing_arg")));
                        return;
                    };
                    let mut pids = Vec::new();
                    for part in value.split([',', ';']) {
                        let part = part.trim();
                        if part.is_empty() {
                            continue;
                        }
                        let Some(pid) = parse_number(part, 10) else {
                            self.console_ps_usage(format!(
                                "{}: {part}",
                                t!("console_invalid_number")
                            ));
                            return;
                        };
                        pids.push(pid as u32);
                    }
                    pid_filter = Some(pids);
                    index += 1;
                }
                "-rst" => restart = true,
                "-kill" => kill = true,
                "-mods" => {
                    let Some(value) = tokens.get(index + 1) else {
                        self.console_ps_usage(format!("{}: -mods", t!("console_missing_arg")));
                        return;
                    };
                    let Some(pid) = parse_number(value, 10) else {
                        self.console_ps_usage(format!("{}: {value}", t!("console_invalid_number")));
                        return;
                    };
                    mods_pid = Some(pid as u32);
                    index += 1;
                }
                "-inject" => {
                    let Some(pid_raw) = tokens.get(index + 1) else {
                        self.console_ps_usage(format!(
                            "{}: -inject <pid> <dll>",
                            t!("console_missing_arg")
                        ));
                        return;
                    };
                    let dll = tokens[index + 2..].join(" ");
                    let Some(pid) = parse_number(pid_raw, 10) else {
                        self.console_ps_usage(format!(
                            "{}: {pid_raw}",
                            t!("console_invalid_number")
                        ));
                        return;
                    };
                    inject = Some((pid as u32, dll));
                    index = tokens.len();
                }
                other => {
                    self.console_ps_usage(format!("{}: {other}", t!("console_invalid_option")));
                    return;
                }
            }
            index += 1;
        }
        if let Some((pid, dll)) = inject {
            let request =
                crate::application::files::InjectDllRequest::new(pid, PathBuf::from(&dll));
            self.execute_user(Ok(request));
            self.push_console_line(format!(
                "{}: {dll} -> {pid}",
                t!("console_inject_submitted")
            ));
            return;
        }
        if let Some(pid) = mods_pid {
            self.spawn_console_job(move |_cancel| {
                let details =
                    query_scoped(pid, ProcessDetailsScope::MODULES).map_err(AppError::from)?;
                let table = &details.modules;
                let mut lines = vec![format_table_header(table)];
                lines.extend(format_table_rows(table));
                Ok(lines)
            });
            return;
        }

        let mut flat = Vec::new();
        flatten_nodes(&self.processes, &mut flat);
        let matched: Vec<&ProcessNode> = flat
            .into_iter()
            .filter(|node| {
                if let Some(filter) = &name_filter
                    && !node.name.to_ascii_lowercase().contains(filter)
                {
                    return false;
                }
                if let Some(filter) = &path_filter
                    && !node.path.to_ascii_lowercase().contains(filter)
                {
                    return false;
                }
                if let Some(pids) = &pid_filter {
                    let Some(pid) = node.pid.parse::<u32>().ok() else {
                        return false;
                    };
                    if !pids.contains(&pid) {
                        return false;
                    }
                }
                true
            })
            .collect();

        if restart || kill {
            if name_filter.is_none() && path_filter.is_none() && pid_filter.is_none() {
                self.push_console_line(t!("console_action_requires_filter").to_string());
                return;
            }
            if matched.is_empty() {
                self.push_console_line(t!("console_no_matching_process").to_string());
                return;
            }
            let pids: Vec<u32> = matched
                .iter()
                .filter_map(|node| node.pid.parse::<u32>().ok())
                .collect();
            let mut lines = Vec::new();
            for pid in pids {
                let ok = if restart {
                    self.execute_user(Ok(crate::application::process::ProcessRestartRequest::new(
                        pid,
                    )))
                    .completed()
                    .is_some()
                } else {
                    self.execute_user(Ok(
                        crate::application::process::ProcessTerminateRequest::new(pid),
                    ))
                    .completed()
                    .is_some()
                };
                lines.push(format!(
                    "{pid}: {}",
                    if ok {
                        t!("succeeded").to_string()
                    } else {
                        t!("collect_failed").to_string()
                    }
                ));
            }
            self.push_console_lines(lines);
            return;
        }

        let mut lines = vec![format!(
            "{:<8} {:<8} {:<28} {}",
            "PID", "PPID", "Name", "Path"
        )];
        for node in matched {
            lines.push(format!(
                "{:<8} {:<8} {:<28} {}",
                node.pid,
                node.ppid,
                process_display_name(node),
                node.path
            ));
        }
        if lines.len() == 1 {
            lines.push(t!("console_no_matching_process").to_string());
        }
        self.push_console_lines(lines);
    }

    fn console_ps_usage(&mut self, detail: String) {
        self.push_console_line(format!(
            "{}: {detail}\n{}",
            t!("console_command_failed"),
            t!("console_usage_ps")
        ));
    }

    fn console_cmd(&mut self, arg: &str) {
        let command = arg.trim().to_owned();
        if command.is_empty() {
            self.push_console_line(format!("{}: .cmd", t!("console_missing_arg")));
            return;
        }
        self.spawn_console_job(move |cancel| {
            run_shell_command(ConsoleShell::Cmd, &command, &cancel)
        });
    }

    fn console_pwsh(&mut self, arg: &str) {
        let command = arg.trim().to_owned();
        if command.is_empty() {
            self.push_console_line(format!("{}: .pwsh", t!("console_missing_arg")));
            return;
        }
        self.spawn_console_job(move |cancel| {
            run_shell_command(ConsoleShell::PowerShell, &command, &cancel)
        });
    }

    fn console_start(&mut self, arg: &str) {
        let command = arg.trim();
        if command.is_empty() {
            self.push_console_line(format!("{}: .start", t!("console_missing_arg")));
            return;
        }
        let Some((program, args)) = crate::windows::system::desktop::split_command_line(command)
        else {
            self.push_console_line(format!("{}: {command}", t!("console_command_failed")));
            return;
        };
        match crate::windows::system::desktop::spawn_process(&program, &args, None, false) {
            Ok(()) => self.push_console_line(format!("{}: {command}", t!("console_started"))),
            Err(error) => {
                self.push_console_line(format!("{}: {error}", t!("console_command_failed")))
            }
        }
    }

    fn console_mm(&mut self, arg: &str) {
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        if tokens.is_empty() {
            let lines: Vec<String> = crate::windows::kernel::system::memory_info()
                .into_iter()
                .map(|(key, value)| format!("{key}: {value}"))
                .collect();
            self.push_console_lines(lines);
            return;
        }
        match tokens[0] {
            "i" => {
                let Some(pid) = tokens.get(1).and_then(|value| parse_number(value, 10)) else {
                    self.push_console_line(t!("console_usage_mm").to_string());
                    return;
                };
                let pid = pid as u32;
                self.spawn_console_job(move |cancel| {
                    let (table, _) = query_memory_cancellable(pid, &cancel);
                    let mut lines = vec![format_table_header(&table)];
                    lines.extend(format_table_rows(&table));
                    Ok(lines)
                });
            }
            "r" => {
                let (Some(pid), Some(addr), Some(size)) = (
                    tokens.get(1).and_then(|value| parse_number(value, 10)),
                    tokens.get(2).and_then(|value| parse_number(value, 16)),
                    tokens.get(3).and_then(|value| parse_number(value, 16)),
                ) else {
                    self.push_console_line(t!("console_usage_mm").to_string());
                    return;
                };
                let size = size as usize;
                if size == 0 || size > MAX_CONSOLE_READ {
                    self.push_console_line(format!(
                        "{}: size {size:#x}",
                        t!("console_invalid_number")
                    ));
                    return;
                }
                let pid = pid as u32;
                self.spawn_console_job(move |_cancel| {
                    let backend = create_memory_backend(MemoryBackendKind::System(pid));
                    let bytes = backend.read_bytes(addr, size)?;
                    Ok(format_hex_dump(addr, &bytes, 16))
                });
            }
            "w" => {
                let (Some(pid), Some(addr), Some(data)) = (
                    tokens.get(1).and_then(|value| parse_number(value, 10)),
                    tokens.get(2).and_then(|value| parse_number(value, 16)),
                    (tokens.len() > 3).then(|| tokens[3..].join("")),
                ) else {
                    self.push_console_line(t!("console_usage_mm").to_string());
                    return;
                };
                let bytes = match parse_hex_payload(&data) {
                    Ok(bytes) => bytes,
                    Err(()) => {
                        self.push_console_line(t!("console_invalid_hex").to_string());
                        return;
                    }
                };
                let pid = pid as u32;
                self.spawn_console_job(move |_cancel| {
                    let backend = create_memory_backend(MemoryBackendKind::System(pid));
                    let written = backend.write(addr, &bytes)?;
                    Ok(vec![format!(
                        "0x{addr:X}: {}",
                        t!("console_written", count = written)
                    )])
                });
            }
            _ => self.push_console_line(t!("console_usage_mm").to_string()),
        }
    }

    fn console_fs(&mut self, arg: &str) {
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        if tokens.is_empty() {
            self.push_console_line(t!("console_usage_fs").to_string());
            return;
        }
        match tokens[0] {
            "i" => {
                let Some(path) = tokens.get(1) else {
                    self.push_console_line(t!("console_usage_fs").to_string());
                    return;
                };
                match std::fs::metadata(path) {
                    Ok(meta) => {
                        let kind = if meta.is_dir() { "directory" } else { "file" };
                        self.push_console_line(format!(
                            "{path}: {kind}, {} {}",
                            meta.len(),
                            t!("bytes")
                        ));
                    }
                    Err(error) => self.push_console_line(format!(
                        "{}: {path}: {error}",
                        t!("console_command_failed")
                    )),
                }
            }
            "r" => {
                let (Some(path), Some(offset), Some(length)) = (
                    tokens.get(1),
                    tokens.get(2).and_then(|value| parse_number(value, 16)),
                    tokens.get(3),
                ) else {
                    self.push_console_line(t!("console_usage_fs").to_string());
                    return;
                };
                let length = if length.eq_ignore_ascii_case("all") {
                    None
                } else {
                    let Some(size) = parse_number(length, 16) else {
                        self.push_console_line(t!("console_usage_fs").to_string());
                        return;
                    };
                    Some(size as usize)
                };
                let path = (*path).to_owned();
                self.spawn_console_job(move |_cancel| {
                    let size = match length {
                        Some(size) => size,
                        None => std::fs::metadata(&path)
                            .map_err(|error| AppError::io("read file metadata", error))?
                            .len()
                            .saturating_sub(offset) as usize,
                    };
                    if size > MAX_CONSOLE_READ {
                        return Err(AppError::backend_other(format!(
                            "read size {size} exceeds limit {MAX_CONSOLE_READ}"
                        )));
                    }
                    let bytes = crate::windows::memory::memory_backend::file_read_range(
                        &path, offset, size,
                    )?;
                    Ok(format_hex_dump(offset, &bytes, 16))
                });
            }
            "w" => {
                let (Some(path), Some(offset), Some(data)) = (
                    tokens.get(1),
                    tokens.get(2).and_then(|value| parse_number(value, 16)),
                    (tokens.len() > 3).then(|| tokens[3..].join("")),
                ) else {
                    self.push_console_line(t!("console_usage_fs").to_string());
                    return;
                };
                let bytes = match parse_hex_payload(&data) {
                    Ok(bytes) => bytes,
                    Err(()) => {
                        self.push_console_line(t!("console_invalid_hex").to_string());
                        return;
                    }
                };
                let path = (*path).to_owned();
                self.spawn_console_job(move |_cancel| {
                    use std::io::{Seek, SeekFrom, Write};
                    let mut file = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .create(true)
                        .open(&path)
                        .map_err(|error| AppError::io("open file", error))?;
                    file.seek(SeekFrom::Start(offset))
                        .map_err(|error| AppError::io("seek file", error))?;
                    file.write_all(&bytes)
                        .map_err(|error| AppError::io("write file", error))?;
                    file.flush()
                        .map_err(|error| AppError::io("flush file", error))?;
                    Ok(vec![format!(
                        "{path} @ 0x{offset:X}: {}",
                        t!("console_written", count = bytes.len())
                    )])
                });
            }
            _ => self.push_console_line(t!("console_usage_fs").to_string()),
        }
    }

    fn console_mcp(&mut self, arg: &str) {
        let tokens: Vec<&str> = arg.split_whitespace().collect();
        match tokens.first().copied() {
            None | Some("status") => self.console_mcp_status(),
            Some("start") => {
                let mut port_override = None;
                if let Some(port) = tokens.get(1) {
                    let Some(parsed) = parse_number(port, 10) else {
                        self.push_console_line(format!("{}: {port}", t!("console_invalid_number")));
                        return;
                    };
                    if parsed == 0 || parsed > u16::MAX as u64 {
                        self.push_console_line(format!("{}: {port}", t!("console_invalid_number")));
                        return;
                    }
                    port_override = Some(parsed as u16);
                }
                let request = crate::application::mcp::service::StartMcpRequest::new(port_override)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "console",
                        entry: "mcp_start",
                    });
                if self.execute_user(Ok(request)).completed().is_none() {
                    return;
                }
                self.console_mcp_status();
            }
            Some("stop") => {
                let request = crate::application::mcp::service::StopMcpRequest::new().with_origin(
                    crate::application::operation::UiOrigin {
                        page: "console",
                        entry: "mcp_stop",
                    },
                );
                let _ = self.execute_user(Ok(request));
                self.console_mcp_status();
            }
            Some("token") => {
                match crate::services::config::ensure_mcp_token(&mut self.settings) {
                    Ok(true) => self.save_config(),
                    Ok(false) => {}
                    Err(error) => {
                        self.push_console_line(error);
                        return;
                    }
                }
                let token = self.settings.mcp_token.clone();
                self.push_console_line(token);
            }
            Some(other) => self.push_console_line(format!(
                "{}: {other}\n{}",
                t!("console_invalid_option"),
                t!("console_usage_mcp")
            )),
        }
    }

    fn console_mcp_status(&mut self) {
        use crate::services::mcp::McpServiceStatus;
        let status = self.mcp_status();
        let (state, addr, port) = match status {
            McpServiceStatus::Running { addr, port } => {
                (t!("running").to_string(), addr, port.to_string())
            }
            McpServiceStatus::Starting => (
                t!("mcp_starting").to_string(),
                self.settings.mcp_addr.clone(),
                self.settings.mcp_port.clone(),
            ),
            McpServiceStatus::Failed(error) => (
                format!("{}: {error}", t!("mcp_failed")),
                self.settings.mcp_addr.clone(),
                self.settings.mcp_port.clone(),
            ),
            McpServiceStatus::Stopped => (
                t!("stopped").to_string(),
                self.settings.mcp_addr.clone(),
                self.settings.mcp_port.clone(),
            ),
        };
        let line = t!(
            "console_mcp_status",
            state = state.as_str(),
            addr = addr.as_str(),
            port = port.as_str()
        )
        .to_string();
        self.push_console_line(line);
    }
}

fn process_display_name(node: &ProcessNode) -> String {
    if node.is_wow64 {
        format!("{} *32", node.name)
    } else {
        node.name.clone()
    }
}

fn flatten_nodes<'a>(nodes: &'a [ProcessNode], out: &mut Vec<&'a ProcessNode>) {
    for node in nodes {
        out.push(node);
        flatten_nodes(&node.children, out);
    }
}

struct PipelineSegment<'a> {
    delimiter: Option<usize>,
    text: &'a str,
}

fn split_console_pipeline(input: &str) -> Vec<PipelineSegment<'_>> {
    let mut segments = Vec::new();
    let mut segment_start = 0usize;
    let mut delimiter = None;
    let mut quote: Option<char> = None;
    for (index, ch) in input.char_indices() {
        match quote {
            Some(active) if ch == active => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '|' => {
                segments.push(PipelineSegment {
                    delimiter,
                    text: &input[segment_start..index],
                });
                segment_start = index + ch.len_utf8();
                delimiter = Some(index);
            }
            None => {}
        }
    }
    segments.push(PipelineSegment {
        delimiter,
        text: &input[segment_start..],
    });
    segments
}

fn is_grep_segment(text: &str) -> bool {
    let head = text.trim_start().split_whitespace().next().unwrap_or("");
    head.trim_start_matches('.').eq_ignore_ascii_case("grep")
}

fn parse_grep_pipeline(input: &str) -> Result<(String, Vec<ConsoleLineFilter>), String> {
    let segments = split_console_pipeline(input);
    let Some(first) = segments
        .iter()
        .position(|segment| is_grep_segment(segment.text))
    else {
        return Ok((input.trim().to_owned(), Vec::new()));
    };
    let Some(delimiter) = segments[first].delimiter else {
        return Err(t!("console_grep_usage").to_string());
    };
    let base = input[..delimiter].trim_end().to_owned();
    if base.is_empty() {
        return Err(t!("console_grep_usage").to_string());
    }
    let mut filters = Vec::with_capacity(segments.len() - first);
    for segment in &segments[first..] {
        if !is_grep_segment(segment.text) {
            return Err(t!("console_grep_usage").to_string());
        }
        filters.push(parse_grep_filter(segment.text)?);
    }
    Ok((base, filters))
}

fn parse_grep_filter(segment: &str) -> Result<ConsoleLineFilter, String> {
    let tokens = split_grep_tokens(segment.trim())
        .map_err(|_| t!("console_grep_usage").to_string())?;
    let Some(command) = tokens.first() else {
        return Err(t!("console_grep_usage").to_string());
    };
    if !command.trim_start_matches('.').eq_ignore_ascii_case("grep") {
        return Err(t!("console_grep_usage").to_string());
    }
    let mut ignore_case = false;
    let mut invert = false;
    let mut fixed = false;
    let mut options_done = false;
    let mut pattern_parts = Vec::new();
    for token in tokens.iter().skip(1) {
        if !options_done {
            if token == "--" {
                options_done = true;
                continue;
            }
            if token.starts_with('-') && token.len() > 1 {
                match token.as_str() {
                    "--ignore-case" => {
                        ignore_case = true;
                        continue;
                    }
                    "--invert-match" => {
                        invert = true;
                        continue;
                    }
                    "--fixed-strings" => {
                        fixed = true;
                        continue;
                    }
                    "--extended-regexp" => continue,
                    _ => {}
                }
                if token.starts_with("--") {
                    return Err(format!("{}: {token}", t!("console_invalid_option")));
                }
                for ch in token[1..].chars() {
                    match ch {
                        'i' => ignore_case = true,
                        'v' => invert = true,
                        'F' => fixed = true,
                        'E' => {}
                        _ => {
                            return Err(format!("{}: {token}", t!("console_invalid_option")));
                        }
                    }
                }
                continue;
            }
            options_done = true;
        }
        pattern_parts.push(token.clone());
    }
    if pattern_parts.is_empty() {
        return Err(t!("console_grep_usage").to_string());
    }
    let pattern = pattern_parts.join(" ");
    ConsoleLineFilter::new(&pattern, ignore_case, invert, fixed)
        .map_err(|error| format!("{}: {error}", t!("console_grep_invalid_pattern")))
}

fn split_grep_tokens(input: &str) -> Result<Vec<String>, ()> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut quote: Option<char> = None;
    for ch in input.chars() {
        match quote {
            Some(active) if ch == active => {
                quote = None;
                has_token = true;
            }
            Some(_) => {
                current.push(ch);
                has_token = true;
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                has_token = true;
            }
            None if ch.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
            }
            None => {
                current.push(ch);
                has_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err(());
    }
    if has_token {
        tokens.push(current);
    }
    Ok(tokens)
}

fn apply_console_line_filters(
    lines: Vec<String>,
    filters: &[ConsoleLineFilter],
) -> Vec<String> {
    if filters.is_empty() {
        return lines;
    }
    let had_lines = !lines.is_empty();
    let filtered: Vec<String> = lines
        .into_iter()
        .filter(|line| filters.iter().all(|filter| filter.matches(line)))
        .collect();
    if filtered.is_empty() && had_lines {
        vec![t!("console_grep_no_match").to_string()]
    } else {
        filtered
    }
}

fn parse_number(token: &str, default_radix: u32) -> Option<u64> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    let lower = token.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(dec) = lower.strip_prefix("0n") {
        u64::from_str_radix(dec, 10).ok()
    } else if let Some(oct) = lower.strip_prefix("0t") {
        u64::from_str_radix(oct, 8).ok()
    } else if let Some(bin) = lower
        .strip_prefix("0y")
        .or_else(|| lower.strip_prefix("0b"))
    {
        u64::from_str_radix(bin, 2).ok()
    } else {
        u64::from_str_radix(&lower, default_radix).ok()
    }
}

fn parse_hex_payload(text: &str) -> Result<Vec<u8>, ()> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != ',')
        .collect();
    let cleaned = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
        .unwrap_or(&cleaned);
    if cleaned.is_empty() || cleaned.len() % 2 != 0 {
        return Err(());
    }
    hex::decode(cleaned).map_err(|_| ())
}

fn format_hex_dump(address: u64, bytes: &[u8], line_width: usize) -> Vec<String> {
    let line_width = line_width.max(1);
    let mut lines = Vec::new();
    for (row_index, chunk) in bytes.chunks(line_width).enumerate() {
        let row_addr = address.wrapping_add((row_index * line_width) as u64);
        let mut hex = String::new();
        let mut ascii = String::new();
        for index in 0..line_width {
            if let Some(byte) = chunk.get(index) {
                use std::fmt::Write as _;
                let _ = write!(hex, "{byte:02X} ");
                ascii.push(if (0x20..0x7F).contains(byte) {
                    *byte as char
                } else {
                    '.'
                });
            } else {
                hex.push_str("   ");
                ascii.push(' ');
            }
        }
        lines.push(format!("{row_addr:016X}  {hex} {ascii}"));
    }
    if lines.is_empty() {
        lines.push("(none)".into());
    }
    lines
}

fn format_table_header(table: &crate::domain::process_details::DetailTable) -> String {
    table
        .columns
        .iter()
        .map(|(name, _)| name.as_str())
        .collect::<Vec<_>>()
        .join("\t")
}

fn format_table_rows(table: &crate::domain::process_details::DetailTable) -> Vec<String> {
    table.rows.iter().map(|row| row.join("\t")).collect()
}

fn format_win32_message(code: u32) -> String {
    let mut buffer = [0u16; 1024];
    let length = unsafe {
        FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            std::ptr::null(),
            code,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            std::ptr::null(),
        )
    };
    if length > 0 {
        let message = String::from_utf16_lossy(&buffer[..length as usize]);
        let trimmed = message.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    t!("unknown_error_code").to_string()
}

#[derive(Clone, Copy)]
enum ConsoleShell {
    Cmd,
    PowerShell,
}

fn find_executable_in_path(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    std::env::split_paths(&paths).find_map(|dir| {
        let candidate = dir.join(name);
        candidate.is_file().then_some(candidate)
    })
}

fn powershell_program() -> PathBuf {
    if let Some(path) = find_executable_in_path("pwsh.exe") {
        return path;
    }
    if let Some(root) = std::env::var_os("SystemRoot") {
        let candidate =
            PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        if candidate.is_file() {
            return candidate;
        }
    }
    if let Some(path) = find_executable_in_path("powershell.exe") {
        return path;
    }
    PathBuf::from("powershell.exe")
}

fn run_shell_command(
    shell: ConsoleShell,
    command: &str,
    cancel: &CancelToken,
) -> Result<Vec<String>, AppError> {
    use crate::services::child_process::{ChildExit, PipedChild};
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    let mut process = match shell {
        ConsoleShell::Cmd => {
            let mut process = Command::new(
                std::env::var_os("ComSpec")
                    .unwrap_or_else(|| std::ffi::OsString::from("cmd.exe")),
            );
            process.arg("/C").arg(command);
            process
        }
        ConsoleShell::PowerShell => {
            let mut process = Command::new(powershell_program());
            process
                .arg("-NoLogo")
                .arg("-NoProfile")
                .arg("-NonInteractive")
                .arg("-Command")
                .arg(command);
            process
        }
    };
    process.creation_flags(CREATE_NO_WINDOW);
    let mut child = PipedChild::spawn(process, CONSOLE_COMMAND_OUTPUT_LIMIT)
        .map_err(|error| AppError::io("run command", error))?;
    let status = match child.wait_until(CONSOLE_COMMAND_TIMEOUT, cancel) {
        Ok(ChildExit::Exited(status)) => status,
        Ok(ChildExit::Cancelled) => {
            let _ = child.finish_output();
            return Err(AppError::Background(
                crate::application::error::BackgroundError::Cancelled,
            ));
        }
        Ok(ChildExit::TimedOut) => {
            let _ = child.finish_output();
            return Err(AppError::backend_other(format!(
                "{} ({}s)",
                t!("console_command_timed_out"),
                CONSOLE_COMMAND_TIMEOUT.as_secs()
            )));
        }
        Err(error) => {
            let _ = child.finish_output();
            return Err(AppError::io("run command", error));
        }
    };
    let (stdout, stderr) = child.finish_output();
    let mut lines = Vec::new();
    let mut truncated_lines = false;
    for line in stdout.lines().chain(stderr.lines()) {
        if lines.len() >= CONSOLE_COMMAND_LINE_LIMIT {
            truncated_lines = true;
            break;
        }
        lines.push(line.to_owned());
    }
    if truncated_lines {
        lines.push(t!("console_command_output_truncated").to_string());
    }
    if lines.is_empty() {
        lines.push(t!("console_no_output").to_string());
    }
    if !status.success() {
        lines.push(format!(
            "{}: {}",
            t!("console_exit_code"),
            status
                .code()
                .map_or_else(|| "?".to_owned(), |code| code.to_string())
        ));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prefixed_numbers_and_hex_payload() {
        assert_eq!(parse_number("0x400", 10), Some(0x400));
        assert_eq!(parse_number("0n1024", 16), Some(1024));
        assert_eq!(parse_number("0t10", 10), Some(8));
        assert_eq!(parse_number("0y1010", 10), Some(10));
        assert_eq!(parse_number("ff", 16), Some(0xff));
        assert_eq!(
            parse_hex_payload("cc cc 90 90").unwrap(),
            vec![0xcc, 0xcc, 0x90, 0x90]
        );
        assert!(parse_hex_payload("0x").is_err());
        assert!(parse_hex_payload("abc").is_err());
    }

    #[test]
    fn console_echo_uses_short_prompt_and_records_history() {
        let mut app = App::default();
        app.run_console("history");
        assert!(app.console_output.iter().any(|line| line == "> history"));
        assert!(app.console_history.contains(&"history".to_owned()));
        assert!(
            app.console_output
                .iter()
                .all(|line| !line.starts_with("C:\\>"))
        );
    }

    #[test]
    fn grep_pipeline_parses_options_quotes_and_shell_pipes() {
        let (base, filters) =
            parse_grep_pipeline(".cmd dir /b | findstr foo | grep -i 'foo bar'").unwrap();
        assert_eq!(base, ".cmd dir /b | findstr foo");
        assert_eq!(filters.len(), 1);
        assert!(filters[0].matches("xxx FOO BAR yyy"));
        assert!(!filters[0].matches("xxx baz yyy"));

        let (base, filters) =
            parse_grep_pipeline(".pwsh Get-Process | Where-Object CPU -gt 1 | grep -iv temp").unwrap();
        assert_eq!(base, ".pwsh Get-Process | Where-Object CPU -gt 1");
        assert!(filters[0].matches("chrome"));
        assert!(!filters[0].matches("TempFile"));

        let (base, filters) =
            parse_grep_pipeline(".pwsh Write-Output 'a|b' | grep a").unwrap();
        assert_eq!(base, ".pwsh Write-Output 'a|b'");
        assert_eq!(filters.len(), 1);

        let (base, filters) = parse_grep_pipeline(".ps -name grep").unwrap();
        assert_eq!(base, ".ps -name grep");
        assert!(filters.is_empty());
    }

    #[test]
    fn grep_pipeline_rejects_bad_syntax() {
        assert!(parse_grep_pipeline("| grep foo").is_err());
        assert!(parse_grep_pipeline(".ps | grep").is_err());
        assert!(parse_grep_pipeline(".ps | grep -x foo").is_err());
        assert!(parse_grep_pipeline(".ps | grep foo | sort").is_err());
        assert!(parse_grep_pipeline(".ps | grep 'unterminated").is_err());
        assert!(parse_grep_pipeline(".ps | grep '('").is_err());
    }

    #[test]
    fn console_grep_filters_sync_output() {
        let mut app = App::default();
        app.run_console(".fmt 0x10/0x20 | grep -i \"hex: 0x10\"");
        assert_eq!(
            app.console_output
                .iter()
                .filter(|line| line.contains("Hex: 0x10"))
                .count(),
            1
        );
        assert!(
            !app.console_output
                .iter()
                .any(|line| line.contains("Hex: 0x20"))
        );
        assert!(
            app.console_output
                .iter()
                .any(|line| line == "> .fmt 0x10/0x20 | grep -i \"hex: 0x10\"")
        );

        app.run_console(".fmt 0x10 | grep zzz-not-found");
        let expected = t!("console_grep_no_match").to_string();
        assert_eq!(
            app.console_output.last().map(String::as_str),
            Some(expected.as_str())
        );
    }

    #[test]
    fn console_grep_supports_regex_and_fixed_strings() {
        let regex = ConsoleLineFilter::new("^Hex: 0x1.", false, false, false).unwrap();
        assert!(regex.matches("Hex: 0x10   Dec: 0n16"));
        let fixed = ConsoleLineFilter::new("0x1.", false, false, true).unwrap();
        assert!(!fixed.matches("Hex: 0x10   Dec: 0n16"));
        let fixed_literal = ConsoleLineFilter::new("0x10", false, false, true).unwrap();
        assert!(fixed_literal.matches("Hex: 0x10   Dec: 0n16"));
    }

    fn wait_console_jobs(app: &mut App, timeout: Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while !app.console_jobs.is_empty() && std::time::Instant::now() < deadline {
            app.poll_console_jobs();
            std::thread::sleep(Duration::from_millis(10));
        }
        app.poll_console_jobs();
        assert!(app.console_jobs.is_empty(), "console job did not finish");
    }

    #[test]
    fn console_cmd_and_pwsh_support_grep_pipeline() {
        let mut app = App::default();
        app.run_console(".cmd echo opensysview-cmd-grep-ok | grep -i CMD-GREP-OK");
        wait_console_jobs(&mut app, Duration::from_secs(10));
        assert!(
            app.console_output
                .iter()
                .any(|line| line.contains("opensysview-cmd-grep-ok"))
        );
        assert!(
            app.console_output
                .iter()
                .any(|line| line == "> .cmd echo opensysview-cmd-grep-ok | grep -i CMD-GREP-OK")
        );

        let mut app = App::default();
        app.run_console(".pwsh Write-Output opensysview-pwsh-grep-ok | grep PWSH-GREP-OK");
        wait_console_jobs(&mut app, Duration::from_secs(20));
        assert!(
            app.console_output
                .iter()
                .any(|line| line.contains("opensysview-pwsh-grep-ok"))
        );
    }
}
