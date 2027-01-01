//! 表格属性窗口打开与行记录辅助。

use super::*;

use crate::domain::signature;

fn paths_file_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or(path)
        .to_owned()
}

impl App {
    pub(super) fn open_env_edit_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        original_name: Option<String>,
        name: String,
        value: String,
        title_key: &str,
    ) {
        let title = format!("{} - PID {pid}", t!(title_key));
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::EditEnv(EnvEditState {
                pid,
                original_name,
                name,
                value,
                error: String::new(),
            }),
        );
    }

    pub(super) fn kcb_record(
        &self,
        host: &str,
        row_key: Option<&str>,
    ) -> Option<crate::domain::process_details::CallbackInfo> {
        let pid = prop_pid(host)?;
        let index = row_key?.parse::<usize>().ok()?;
        self.proc_details.get(&pid)?.kcb_records.get(index).cloned()
    }

    pub(super) fn memscan_record(
        &self,
        host: &str,
        row_key: Option<&str>,
    ) -> Option<crate::domain::process_details::MemScanInfo> {
        let pid = prop_pid(host)?;
        let index = row_key?.parse::<usize>().ok()?;
        self.proc_details
            .get(&pid)?
            .memscan_records
            .get(index)
            .cloned()
    }

    pub(super) fn memscan_rows_for_host(
        &self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .memscan
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        Some(self.project_host_table(host, headers, details.memscan.rows.clone()))
    }

    pub(super) fn handle_prop_memscan_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
        cells: &[String],
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        let record = self.memscan_record(host, row_key);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_memscan(pid);
                }
                true
            }
            "反汇编地址" => {
                if let Some(record) = record {
                    self.open_memrw_disasm(ui, Some(pid), Some(record.address));
                } else if let Some(address) = cells
                    .iter()
                    .filter_map(|cell| parse_hex_address(cell))
                    .find(|address| *address >= 0x10000)
                {
                    self.open_memrw_disasm(ui, Some(pid), Some(address));
                }
                true
            }
            "复制选中行" => {
                let text = self.project_host_row_text(host, cells);
                ui.copy_text(text);
                self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.memscan_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.memscan_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("memory_scan").to_string();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("memscan_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn peb_address_for(&self, host: &str, row_key: Option<&str>) -> Option<u64> {
        let _pid = prop_pid(host)?;
        let key = row_key?.trim();
        u64::from_str_radix(key.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
    }

    pub(super) fn peb_rows_for_host(&self, host: &str) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .peb
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        Some(self.project_host_table(host, headers, details.peb.rows.clone()))
    }

    pub(super) fn handle_prop_peb_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
        cells: &[String],
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 10);
                }
                true
            }
            "编辑内存" | "查看内存" => {
                if pid != 0 {
                    let address = self.peb_address_for(host, row_key);
                    self.open_memrw_at(ui, Some(pid), address);
                }
                true
            }
            "复制选中行" => {
                let text = self.project_host_row_text(host, cells);
                ui.copy_text(text);
                self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.peb_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.peb_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = tr("PEB").into_owned();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("peb_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn kcb_rows_for_host(&self, host: &str) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .kcb
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        Some(self.project_host_table(host, headers, details.kcb.rows.clone()))
    }

    pub(super) fn handle_prop_kcb_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        let record = self.kcb_record(host, row_key);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 9);
                }
                true
            }
            "加载符号" => {
                self.load_process_kcb_symbols_async(pid);
                true
            }
            "查看内存" => {
                if let Some(record) = record {
                    self.open_memrw_at(ui, Some(pid), Some(record.address));
                }
                true
            }
            "反汇编地址" => {
                if let Some(record) = record {
                    self.open_memrw_disasm(ui, Some(pid), Some(record.address));
                }
                true
            }
            "扫描文件" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_scan_file(path);
                true
            }
            "定位到文件管理" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.locate_in_file_manager(path);
                true
            }
            "定位到资源管理器" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_show_in_explorer(path);
                true
            }
            "属性" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_show_file_properties(path);
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.kcb_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.kcb_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("kernel_callbacks").to_string();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("kcb_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn env_record(&self, host: &str, row_key: Option<&str>) -> Option<(String, String)> {
        let pid = prop_pid(host)?;
        let index = row_key?.parse::<usize>().ok()?;
        let details = self.proc_details.get(&pid)?;
        let row = details.env.rows.get(index)?;
        Some((
            row.first().cloned().unwrap_or_default(),
            row.get(1).cloned().unwrap_or_default(),
        ))
    }

    pub(super) fn env_rows_for_host(&self, host: &str) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .env
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        Some(self.project_host_table(host, headers, details.env.rows.clone()))
    }

    pub(super) fn handle_prop_env_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 8);
                }
                true
            }
            "新增环境变量" => {
                self.open_env_edit_dialog(
                    ui,
                    pid,
                    None,
                    String::new(),
                    String::new(),
                    "add_environment_variable",
                );
                true
            }
            "修改环境变量" => {
                let Some((name, value)) = self.env_record(host, row_key) else {
                    log::warn!("No data available");
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                self.open_env_edit_dialog(
                    ui,
                    pid,
                    Some(name.clone()),
                    name,
                    value,
                    "modify_environment_variable",
                );
                true
            }
            "删除环境变量" => {
                let Some((name, _)) = self.env_record(host, row_key) else {
                    log::warn!("No data available");
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                let title = t!("delete_environment_variable").to_string();
                let prompt = t!("env_delete_confirm", name = name.as_str()).to_string();
                self.show_confirm_dialog(
                    ui,
                    title,
                    prompt,
                    PendingDialogAction::DeleteEnvironmentVariable { pid, name },
                );
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.env_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.env_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("environment").to_string();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("environment_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn window_record(
        &self,
        host: &str,
        row_key: Option<&str>,
    ) -> Option<crate::domain::process_details::WindowInfo> {
        let pid = prop_pid(host)?;
        let index = row_key?.parse::<usize>().ok()?;
        self.proc_details
            .get(&pid)?
            .window_records
            .get(index)
            .cloned()
    }

    pub(super) fn open_gui_window_info(&mut self, ui: &mut Ui<'_>, hwnd: u64) {
        if let Some(info) = crate::windows::system::gui::window_info(hwnd) {
            let state = crate::ui::windows::WindowInfoState {
                pid: info.pid,
                hwnd: info.hwnd,
                original_title: info.title.clone(),
                title: info.title,
                class: info.class,
                original_style: info.style,
                style: info.style,
                original_exstyle: info.exstyle,
                exstyle: info.exstyle,
                selected_style: None,
                selected_exstyle: None,
                error: String::new(),
            };
            self.open_window_info_window(ui, state);
        }
    }

    pub(super) fn open_window_info(&mut self, ui: &mut Ui<'_>, host: &str, row_key: Option<&str>) {
        let Some(record) = self.window_record(host, row_key) else {
            return;
        };
        let state = WindowInfoState {
            pid: prop_pid(host).unwrap_or(0),
            hwnd: record.hwnd,
            original_title: record.title.clone(),
            title: record.title,
            class: record.class,
            original_style: record.style,
            style: record.style,
            original_exstyle: record.exstyle,
            exstyle: record.exstyle,
            selected_style: None,
            selected_exstyle: None,
            error: String::new(),
        };
        self.open_window_info_window(ui, state);
    }

    pub(super) fn window_rows_for_host(
        &self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .windows
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        Some(self.project_host_table(host, headers, details.windows.rows.clone()))
    }

    pub(super) fn handle_prop_window_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        let record = self.window_record(host, row_key);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 6);
                }
                true
            }
            "显示窗口" | "隐藏窗口" => {
                if let Some(record) = record {
                    let visible = label == "显示窗口";
                    let request = crate::application::window::WindowActionRequest::new(
                        record.hwnd,
                        crate::application::window::WindowAction::Show(visible),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "window",
                        entry: "properties_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Updated window visibility");
                        self.refresh_process_tab(pid, 6);
                    }
                }
                true
            }
            "关闭窗口" => {
                if let Some(record) = record {
                    let request = crate::application::window::WindowActionRequest::new(
                        record.hwnd,
                        crate::application::window::WindowAction::Close,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "window",
                        entry: "properties_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Posted WM_CLOSE to window");
                        self.refresh_process_tab(pid, 6);
                    }
                }
                true
            }
            "闪烁窗口" => {
                if let Some(record) = record {
                    match self.flash_window_border(record.hwnd) {
                        Ok(()) => {
                            log::debug!("Flashing window");
                        }
                        Err(error) => {
                            log::error!("Failed to flash window: {error}");
                            self.handle_app_error(
                                error.into(),
                                crate::application::operation::Invocation::User {
                                    window: self.current_filter_window,
                                },
                            );
                        }
                    }
                }
                true
            }
            "激活窗口" => {
                if let Some(record) = record {
                    let request = crate::application::window::WindowActionRequest::new(
                        record.hwnd,
                        crate::application::window::WindowAction::Activate,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "window",
                        entry: "properties_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Activated window");
                    }
                }
                true
            }
            "冻结窗口" => {
                if let Some(record) = record {
                    let request = crate::application::window::WindowActionRequest::new(
                        record.hwnd,
                        crate::application::window::WindowAction::Freeze,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "window",
                        entry: "properties_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Disabled/froze window");
                        self.notify_toast(Some(ToastMessage::info(t!("window_frozen").to_string())));
                    }
                }
                true
            }
            "最大化" | "最小化" => {
                if let Some(record) = record {
                    let action = if label == "最大化" {
                        crate::application::window::WindowAction::Maximize
                    } else {
                        crate::application::window::WindowAction::Minimize
                    };
                    let request =
                        crate::application::window::WindowActionRequest::new(record.hwnd, action)
                            .with_origin(crate::application::operation::UiOrigin {
                                page: "window",
                                entry: "properties_menu",
                            });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Window size changed");
                        self.refresh_process_tab(pid, 6);
                    }
                }
                true
            }
            "窗口置顶" | "取消置顶" => {
                if let Some(record) = record {
                    let topmost = label == "窗口置顶";
                    let request = crate::application::window::WindowActionRequest::new(
                        record.hwnd,
                        crate::application::window::WindowAction::SetTopmost(topmost),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "window",
                        entry: "properties_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Updated window topmost state");
                    }
                }
                true
            }
            "移动到屏幕外" => {
                if let Some(record) = record {
                    let request = crate::application::window::WindowActionRequest::new(
                        record.hwnd,
                        crate::application::window::WindowAction::MoveOffscreen,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "window",
                        entry: "properties_menu",
                    });
                    if let Some(crate::application::window::WindowActionOutput::Offscreen(
                        position,
                    )) = self.execute_user(Ok(request)).completed()
                    {
                        self.offscreen_windows.insert(record.hwnd, position);
                        log::debug!("Moved window off-screen");
                    }
                }
                true
            }
            "移回到屏幕内" => {
                if let Some(record) = record {
                    let saved = self.offscreen_windows.remove(&record.hwnd);
                    let request = crate::application::window::WindowActionRequest::new(
                        record.hwnd,
                        crate::application::window::WindowAction::MoveOnscreen(saved),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "window",
                        entry: "properties_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Moved window on-screen");
                    }
                }
                true
            }
            "查看窗口信息" => {
                self.open_window_info(ui, host, row_key);
                true
            }
            "反汇编地址" => {
                if let Some(record) = record {
                    self.open_memrw_disasm(ui, Some(record.pid), Some(record.wndproc));
                }
                true
            }
            "转到进程" => {
                if let Some(record) = record {
                    self.select_process_pid(record.pid);
                }
                true
            }
            "扫描文件" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_scan_file(path);
                true
            }
            "定位到文件管理" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.locate_in_file_manager(path);
                true
            }
            "定位到资源管理器" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_show_in_explorer(path);
                true
            }
            "属性" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_show_file_properties(path);
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.window_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.window_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("window_information").to_string();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("windows_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn network_record(
        &self,
        host: &str,
        row_key: Option<&str>,
    ) -> Option<crate::domain::process_details::NetworkInfo> {
        let pid = prop_pid(host)?;
        let index = row_key?.parse::<usize>().ok()?;
        self.proc_details
            .get(&pid)?
            .network_records
            .get(index)
            .cloned()
    }

    pub(super) fn network_rows_for_host(
        &self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .network
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        Some(self.project_host_table(host, headers, details.network.rows.clone()))
    }

    pub(super) fn handle_prop_network_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        let record = self.network_record(host, row_key);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 5);
                    self.network_refresh_due = None;
                }
                true
            }
            "动态刷新（1秒）" => {
                self.network_auto_refresh = !self.network_auto_refresh;
                self.network_refresh_due = None;
                self.save_config();
                ui.request_repaint();
                true
            }
            "结束进程" => {
                if pid != 0 {
                    let request = crate::application::process::ProcessTerminateRequest::new(pid)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "process",
                            entry: "network_menu",
                        });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::debug!("Terminated process from network page");
                        self.refresh_process_tab(pid, 5);
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: PID {pid}",
                            t!("process_terminated")
                        ))));
                    }
                }
                true
            }
            "关闭连接" => {
                let Some(record) = record else {
                    log::warn!("No data available");
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                let Some(connection) = record.tcp4.as_ref() else {
                    log::warn!("Close connection unsupported");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("close_connection_unsupported").to_string(),
                    )));
                    return true;
                };
                let request = crate::application::network::Tcp4ConnectionCloseRequest::new(
                    connection.clone(),
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process",
                    entry: "network_menu",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::debug!("Closed TCP connection");
                    self.refresh_process_tab(pid, 5);
                    self.network_refresh_due = None;
                    self.notify_toast(Some(ToastMessage::info(t!("connection_closed").to_string())));
                }
                true
            }
            "转到进程" => {
                if pid != 0 {
                    self.select_process_pid(pid);
                }
                true
            }
            "扫描文件" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_scan_file(path);
                true
            }
            "定位到文件管理" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.locate_in_file_manager(path);
                true
            }
            "定位到资源管理器" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_show_in_explorer(path);
                true
            }
            "属性" => {
                let path = record
                    .as_ref()
                    .map(|record| record.path.trim())
                    .unwrap_or("");
                self.ctx_show_file_properties(path);
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.network_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.network_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("properties").to_string();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("network_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn memory_record(
        &self,
        host: &str,
        row_key: Option<&str>,
    ) -> Option<crate::domain::process_details::MemoryInfo> {
        let pid = prop_pid(host)?;
        let index = row_key?.parse::<usize>().ok()?;
        self.proc_details
            .get(&pid)?
            .memory_records
            .get(index)
            .cloned()
    }

    pub(super) fn memory_rows_for_host(
        &self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .memory
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        let hide_system = self
            .table_hide_system_modules
            .get("p_memory")
            .copied()
            .unwrap_or(false);
        let mut rows = Vec::new();
        for (index, row) in details.memory.rows.iter().enumerate() {
            let key = details
                .memory
                .row_keys
                .get(index)
                .cloned()
                .unwrap_or_else(|| index.to_string());
            let record = key
                .parse::<usize>()
                .ok()
                .and_then(|index| details.memory_records.get(index));
            let Some(record) = record else {
                rows.push(row.clone());
                continue;
            };
            if crate::domain::process_details::memory_row_visible(
                Some(record),
                self.memory_hide_uncommitted,
                self.memory_hide_non_exec,
                self.memory_hide_non_module,
                self.memory_hide_free,
                hide_system,
            ) {
                rows.push(row.clone());
            }
        }
        Some(self.project_host_table(host, headers, rows))
    }

    pub(super) fn handle_prop_memory_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        let record = self.memory_record(host, row_key);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 4);
                }
                true
            }
            "隐藏未提交内存" => {
                self.memory_hide_uncommitted = !self.memory_hide_uncommitted;
                self.save_config();
                ui.request_repaint();
                true
            }
            "隐藏不可执行内存" => {
                self.memory_hide_non_exec = !self.memory_hide_non_exec;
                self.save_config();
                ui.request_repaint();
                true
            }
            "隐藏非模块内存" => {
                self.memory_hide_non_module = !self.memory_hide_non_module;
                self.save_config();
                ui.request_repaint();
                true
            }
            "隐藏释放区域" => {
                self.memory_hide_free = !self.memory_hide_free;
                self.save_config();
                ui.request_repaint();
                true
            }
            "查看内存" => {
                if let Some(record) = record {
                    self.open_memrw_at(ui, Some(pid), Some(record.address));
                } else {
                    log::warn!("No data available");
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                }
                true
            }
            "OEP对比" => {
                let Some(record) = record else {
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                let path = record.module.trim();
                if path.is_empty() {
                    self.notify_toast(Some(ToastMessage::warn(t!("no_module_path").to_string())));
                    return true;
                }
                let base = if record.kind == "MEM_IMAGE" {
                    record.base
                } else {
                    record.address
                };
                self.open_oep_compare_dialog(ui, pid, path, base, paths_file_name(path));
                true
            }
            "转储为PE" => {
                let Some(record) = record else {
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                let mut dump_base = None;
                let candidates: Vec<u64> = if record.kind == "MEM_IMAGE" {
                    vec![record.base, record.address]
                } else {
                    vec![record.address, record.base]
                };
                for candidate in candidates {
                    if candidate != 0
                        && crate::windows::process::process_ops::remote_pe_base_info(pid, candidate)
                            .is_ok()
                    {
                        dump_base = Some(candidate);
                        break;
                    }
                }
                let Some(base) = dump_base else {
                    self.notify_toast(Some(ToastMessage::warn(t!("invalid_pe_region").to_string())));
                    return true;
                };
                let name = if record.module.trim().is_empty() {
                    record.area.clone()
                } else {
                    paths_file_name(record.module.trim())
                };
                self.open_dump_module_pe_dialog(ui, pid, base, name);
                true
            }
            "查看VAD" => {                 if pid != 0 {                     self.open_vad_detail(ui, pid);                 } else {                     self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));                 }                 true             }             "查看进程页表" => {
                if let Some(record) = record {
                    self.open_address_translation_detail(ui, pid, record.address);
                } else {
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                }
                true
            }
            "Dump内存" => {
                let title = tr("Dump内存").into_owned();
                let Some(record) = record else {
                    log::warn!("No data available");
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                let request = crate::application::memory::ReadProcessMemoryRequest::new(
                    pid,
                    record.address,
                    record.size,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "memory",
                    entry: "context_menu",
                });
                if let Some(bytes) = self.execute_user(Ok(request)).completed() {
                    log::debug!("Dumped process memory");
                    self.pending_memory_dump = Some(bytes);
                    ui.show_file_dialog(
                        "proc-memory-dump",
                        FileDialog::save_file().title(title).file_name(format!(
                            "mem_{pid}_{:X}_{:X}.bin",
                            record.address, record.size
                        )),
                    );
                }
                true
            }
            "扫描模块内存" => {
                if let Some(record) = record {
                    self.open_module_scan(pid, record.address, record.size);
                }
                true
            }
            "修改内存属性" => {
                if let Some(record) = record {
                    let title = format!(
                        "{} - PID {} @ 0x{:X}",
                        t!("memory_information"),
                        pid,
                        record.address
                    );
                    let state = MemoryProtectState {
                        pid,
                        address: record.address,
                        size: record.size,
                        protect_input: format!("0x{:X}", record.protect),
                        status: String::new(),
                        status_ok: true,
                    };
                    self.open_page_dialog(
                        ui,
                        title,
                        crate::ui::windows::PageDialog::MemoryProtect(state),
                    );
                }
                true
            }
            "定位内存" => {
                let title = format!("{} - PID {pid}", t!("locate_memory_address"));
                self.open_page_dialog(
                    ui,
                    title,
                    crate::ui::windows::PageDialog::LocateMemory {
                        pid,
                        addr_input: String::new(),
                        error: String::new(),
                    },
                );
                true
            }
            "扫描文件" => {
                let Some(record) = record else {
                    return true;
                };
                let path = PathBuf::from(record.module.trim());
                if !record.module.trim().is_empty() && path.is_file() {
                    self.open_scan_path(path);
                } else {
                    self.open_module_scan(pid, record.address, record.size);
                }
                true
            }
            "定位到资源管理器" => {
                let path = record
                    .as_ref()
                    .map(|record| record.module.trim())
                    .unwrap_or("");
                self.ctx_show_in_explorer(path);
                true
            }
            "定位到文件管理" => {
                let path = record
                    .as_ref()
                    .map(|record| record.module.trim())
                    .unwrap_or("");
                self.locate_in_file_manager(path);
                true
            }
            "属性" => {
                let path = record
                    .as_ref()
                    .map(|record| record.module.trim())
                    .unwrap_or("");
                self.ctx_show_file_properties(path);
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.memory_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.memory_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("memory_information").to_string();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("memory_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn handle_record(
        &self,
        host: &str,
        row_key: Option<&str>,
    ) -> Option<crate::domain::process_details::HandleInfo> {
        let pid = prop_pid(host)?;
        let index = row_key?.parse::<usize>().ok()?;
        self.proc_details
            .get(&pid)?
            .handle_records
            .get(index)
            .cloned()
    }

    pub(super) fn open_handle_permissions_window(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        row_key: Option<&str>,
    ) {
        let Some(pid) = prop_pid(host) else {
            return;
        };
        let Some(record) = self.handle_record(host, row_key) else {
            self.notify_toast(Some(ToastMessage::info(t!("handle_value").to_string())));
            return;
        };
        let request = crate::application::handle::GetHandleSecurityRequest::new(
            pid,
            record.handle,
            record.kind.clone(),
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "handle_security",
            entry: "context_menu",
        });
        let Some(sddl) = self.execute_user(Ok(request)).completed() else {
            return;
        };
        let state = crate::ui::windows::HandlePermissionsState {
            pid,
            handle: record.handle,
            kind: record.kind,
            name: record.name,
            object: record.object,
            sddl,
            status: String::new(),
            status_ok: true,
        };
        let title = format!(
            "{} - PID {pid} - 0x{:X}",
            t!("modify_handle_permissions"),
            state.handle
        );
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::HandlePermissions(state),
        );
    }

    pub(super) fn open_handle_access_window(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        row_key: Option<&str>,
    ) {
        let Some(pid) = prop_pid(host) else {
            return;
        };
        let Some(record) = self.handle_record(host, row_key) else {
            self.notify_toast(Some(ToastMessage::info(t!("handle_value").to_string())));
            return;
        };
        let state = HandleAccessState {
            pid,
            handle: record.handle,
            kind: record.kind,
            name: record.name,
            object: record.object,
            access_input: format!("0x{:X}", record.access),
            status: String::new(),
            status_ok: true,
        };
        let title = format!(
            "{} - PID {pid} - 0x{:X}",
            t!("handle_access_edit_title"),
            state.handle
        );
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::HandleAccess(state),
        );
    }

    pub(super) fn handle_rows_for_host(
        &self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let headers = details
            .handles
            .columns
            .iter()
            .map(|(name, _)| tr(name).into_owned())
            .collect();
        let handle_kind = self.handle_kind_filters.get(host).cloned().flatten();
        let mut rows = Vec::new();
        for (index, row) in details.handles.rows.iter().enumerate() {
            let record = details
                .handles
                .row_keys
                .get(index)
                .and_then(|key| key.parse::<usize>().ok())
                .and_then(|index| details.handle_records.get(index));
            if crate::domain::process_details::handle_row_visible(
                record,
                self.handle_hide_unnamed,
                handle_kind.as_deref(),
            ) {
                rows.push(row.clone());
            }
        }
        Some(self.project_host_table(host, headers, rows))
    }

    pub(super) fn handle_prop_handle_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        row_key: Option<&str>,
        _cells: &[String],
    ) -> bool {
        let pid = prop_pid(host).unwrap_or(0);
        let record = self.handle_record(host, row_key);
        let handle = record.as_ref().map(|record| record.handle);
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 3);
                }
                true
            }
            "关闭句柄" => {
                let Some(handle) = handle else {
                    self.notify_toast(Some(ToastMessage::info(t!("handle_value").to_string())));
                    return true;
                };
                let request = crate::application::handle::CloseHandleRequest::new(pid, handle)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "handle",
                        entry: "context_menu",
                    });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::debug!("Closed handle");
                    self.refresh_process_tab(pid, 3);
                    self.notify_toast(Some(ToastMessage::info(t!("handle_closed").to_string())));
                }
                true
            }
            "复制句柄" => {
                let Some(handle) = handle else {
                    self.notify_toast(Some(ToastMessage::info(t!("handle_value").to_string())));
                    return true;
                };
                let request = crate::application::handle::DuplicateHandleRequest::new(pid, handle)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "handle",
                        entry: "context_menu",
                    });
                if let Some(duplicated) = self.execute_user(Ok(request)).completed() {
                    let value = duplicated.0 as usize as u64;
                    log::debug!("Duplicated handle");
                    self.duplicated_handles.push(duplicated);
                    ui.copy_text(format!("0x{value:X}"));
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: 0x{value:X}",
                        t!("handle_duplicated")
                    ))));
                }
                true
            }
            "修改句柄访问" => {
                self.open_handle_access_window(ui, host, row_key);
                true
            }
            "修改句柄权限" => {
                self.open_handle_permissions_window(ui, host, row_key);
                true
            }
            "转存到文件" => {
                let title = t!("dump_handle_file").to_string();
                let Some(record) = record else {
                    log::warn!("Handle value unavailable");
                    self.notify_toast(Some(ToastMessage::warn(t!("handle_value").to_string())));
                    return true;
                };
                if record.kind != "File" {
                    log::warn!("Handle is not a File object");
                    self.notify_toast(Some(ToastMessage::warn(t!("handle_dump_not_file").to_string())));
                    return true;
                }
                let request =
                    crate::application::handle::ReadFileHandleRequest::new(pid, record.handle)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "handle",
                            entry: "context_menu",
                        });
                if let Some(bytes) = self.execute_user(Ok(request)).completed() {
                    log::debug!("Dumped file handle content");
                    let file_name = record
                        .name
                        .rsplit(['\\', '/'])
                        .next()
                        .filter(|part| !part.trim().is_empty())
                        .unwrap_or("handle_dump.bin")
                        .to_owned();
                    self.pending_handle_dump = Some(bytes);
                    ui.show_file_dialog(
                        "proc-handle-dump",
                        FileDialog::save_file().title(title).file_name(file_name),
                    );
                }
                true
            }
            "隐藏无名称" => {
                self.handle_hide_unnamed = !self.handle_hide_unnamed;
                self.save_config();
                true
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.handle_rows_for_host(host) {
                    self.copy_table_rows(ui, &rows);
                }
                true
            }
            "导出json" | "导出txt" | "导出html" => {
                if let Some((headers, rows)) = self.handle_rows_for_host(host) {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("handle_information").to_string();
                    self.export_table_rows(
                        ui,
                        format,
                        headers,
                        rows,
                        &format!("handles_{pid}"),
                        &title,
                    );
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn thread_rows_for_host(
        &self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let pid = prop_pid(host)?;
        let details = self.proc_details.get(&pid)?;
        let mut table = details.threads.as_ref().clone();
        table.retain_rows(|index, row| {
            crate::domain::process_details::thread_row_visible(
                row,
                details
                    .threads
                    .row_classes
                    .get(index)
                    .and_then(|class| class.as_deref()),
                self.thread_hide_system_module,
                self.thread_non_module_only,
            )
        });
        let headers = table
            .columns
            .iter()
            .map(|(title, _)| tr(title).into_owned())
            .collect();
        Some(self.project_host_table(host, headers, table.rows))
    }

    pub(super) fn handle_thread_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        use crate::domain::process_details::{THREAD_COL_ADDRESS, THREAD_COL_PATH, THREAD_COL_TID};
        let pid = prop_pid(host).unwrap_or(0);
        let tid = cells
            .get(THREAD_COL_TID)
            .and_then(|value| value.trim().parse::<u32>().ok());
        let path = cells
            .get(THREAD_COL_PATH)
            .map(|value| value.trim())
            .filter(|value| !value.is_empty() && *value != "-")
            .map(str::to_owned)
            .unwrap_or_default();
        match label {
            "刷新" => {
                if pid != 0 {
                    self.refresh_process_tab(pid, 1);
                }
            }
            "挂起线程" => {
                let Some(tid) = tid else {
                    log::warn!("Thread ID unavailable");
                    self.notify_toast(Some(ToastMessage::warn(t!("thread_id_unavailable").to_string())));
                    return true;
                };
                match suspend_thread(tid) {
                    Ok(()) => {
                        if pid != 0 {
                            self.refresh_process_tab(pid, 1);
                        }
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: TID {tid}",
                            t!("thread_suspended")
                        ))));
                    }
                    Err(error) => {
                        log::error!("Failed to suspend thread: {error}");
                        self.notify_toast(Some(ToastMessage::error(format!(
                            "{}: {error}",
                            t!("failed_to_suspend_thread")
                        ))));
                    }
                }
            }
            "恢复线程" => {
                let Some(tid) = tid else {
                    log::warn!("Thread ID unavailable");
                    self.notify_toast(Some(ToastMessage::warn(t!("thread_id_unavailable").to_string())));
                    return true;
                };
                match resume_thread(tid) {
                    Ok(()) => {
                        if pid != 0 {
                            self.refresh_process_tab(pid, 1);
                        }
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: TID {tid}",
                            t!("thread_resumed")
                        ))));
                    }
                    Err(error) => {
                        log::error!("Failed to resume thread: {error}");
                        self.notify_toast(Some(ToastMessage::error(format!(
                            "{}: {error}",
                            t!("failed_to_resume_thread")
                        ))));
                    }
                }
            }
            "结束线程" => {
                let Some(tid) = tid else {
                    log::warn!("Thread ID unavailable");
                    self.notify_toast(Some(ToastMessage::warn(t!("thread_id_unavailable").to_string())));
                    return true;
                };
                match terminate_thread(tid) {
                    Ok(()) => {
                        if pid != 0 {
                            self.refresh_process_tab(pid, 1);
                        }
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: TID {tid}",
                            t!("thread_terminated")
                        ))));
                    }
                    Err(error) => {
                        log::error!("Failed to terminate thread: {error}");
                        self.notify_toast(Some(ToastMessage::error(format!(
                            "{}: {error}",
                            t!("failed_to_terminate_thread")
                        ))));
                    }
                }
            }
            "查看基本信息" => {
                if pid != 0 {
                    self.open_thread_info_tab(ui, pid, tid, 0);
                }
            }
            "属性" => {
                self.ctx_show_file_properties(&path);
            }
            "查看TEB" => {
                if pid != 0 {
                    self.open_thread_info_tab(ui, pid, tid, 1);
                }
            }
            "查看ETHREAD" => {
                if pid != 0 {
                    self.open_thread_info_tab(ui, pid, tid, 2);
                }
            }
            "查看线程栈" => {
                if pid != 0 {
                    self.open_thread_info_tab(ui, pid, tid, 3);
                }
            }
            "反汇编地址" => {
                if pid != 0 {
                    let address = cells
                        .get(THREAD_COL_ADDRESS)
                        .and_then(|value| parse_hex_address(value));
                    self.open_memrw_disasm(ui, Some(pid), address);
                }
            }
            "查看入口内存区域" => {
                let address = cells
                    .get(THREAD_COL_ADDRESS)
                    .and_then(|value| parse_hex_address(value));
                if let (Some(pid), Some(address)) = ((pid != 0).then_some(pid), address) {
                    self.open_memrw_at(ui, Some(pid), Some(address));
                } else {
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("thread_entry_address_unavailable").to_string(),
                    )));
                }
            }
            "高亮非模块线程" => {
                self.thread_highlight_non_module = !self.thread_highlight_non_module;
                self.save_config();
                ui.request_repaint();
            }
            "仅显示非模块线程" => {
                self.thread_non_module_only = !self.thread_non_module_only;
                self.save_config();
                ui.request_repaint();
            }
            "不显示系统模块" => {
                self.thread_hide_system_module = !self.thread_hide_system_module;
                self.save_config();
                self.notify_toast(Some(ToastMessage::info(
                    t!(if self.thread_hide_system_module {
                        "system_modules_hidden"
                    } else {
                        "system_modules_shown"
                    })
                    .to_string(),
                )));
            }
            "扫描文件" => {
                self.ctx_scan_file(&path);
            }
            "定位到文件管理" => {
                self.locate_in_file_manager(&path);
            }
            "定位到资源管理器" => {
                self.ctx_show_in_explorer(&path);
            }
            "复制单格" => {
                ui.copy_text(cells.first().cloned().unwrap_or_default());
                self.notify_toast(Some(ToastMessage::info(t!("cell_copied").to_string())));
            }
            "复制选中行" => {
                let text = self.project_host_row_text(host, cells);
                ui.copy_text(text);
                self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
            }
            "复制全部数据" => {
                let Some((_, rows)) = self.thread_rows_for_host(host) else {
                    log::warn!("线程数据尚未加载");
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                let text = rows
                    .iter()
                    .map(|row| row.join("\t"))
                    .collect::<Vec<_>>()
                    .join("\n");
                ui.copy_text(text);
                self.notify_toast(Some(ToastMessage::info(t!("copied_to_clipboard").to_string())));
            }
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let Some((headers, rows)) = self.thread_rows_for_host(host) else {
                    log::warn!("线程数据尚未加载");
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                self.pending_proc_export = Some((format.to_owned(), headers, rows));
                let title = t!("export_data").to_string();
                let filter_name = match format {
                    "json" => "JSON",
                    "txt" => "TXT",
                    _ => "HTML",
                };
                ui.show_file_dialog(
                    "proc-export",
                    FileDialog::save_file()
                        .title(title)
                        .filter(filter_name, &[format])
                        .file_name(format!("threads.{format}")),
                );
            }
            _ => return false,
        }
        true
    }

    pub(super) fn thread_info_data(
        &mut self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let (pid, tid, tab) = thread_host(host)?;
        self.ensure_process_scope(
            pid,
            crate::domain::process_details::ProcessDetailsScope::THREADS,
        );
        let details = self.proc_details.get(&pid)?;
        let thread = details
            .thread_details
            .iter()
            .find(|thread| thread.tid == tid)
            .or_else(|| details.thread_details.first())?;
        let table = thread.table_for_tab(tab);
        let headers: Vec<String> = table
            .columns
            .iter()
            .map(|(title, _)| tr(title).into_owned())
            .collect();
        let rows = if tab == 3 && self.thread_hide_system_module {
            table
                .rows
                .iter()
                .enumerate()
                .filter(|(index, _)| {
                    row_class_has(
                        table
                            .row_classes
                            .get(*index)
                            .and_then(|class| class.as_deref()),
                        "row-yellow",
                    )
                })
                .map(|(_, row)| row.clone())
                .collect()
        } else {
            table.rows.clone()
        };
        Some(self.project_host_table(host, headers, rows))
    }

    pub(super) fn thread_info_edit_address(&mut self, host: &str, cells: &[String]) -> Option<u64> {
        let (pid, tid, tab) = thread_host(host)?;
        if tab == 1 {
            self.ensure_process_scope(
                pid,
                crate::domain::process_details::ProcessDetailsScope::THREADS,
            );
            if let Some(details) = self.proc_details.get(&pid)
                && let Some(thread) = details
                    .thread_details
                    .iter()
                    .find(|thread| thread.tid == tid)
                    .or_else(|| details.thread_details.first())
            {
                let base = thread.teb.rows.first().and_then(|row| {
                    row.get(0)
                        .and_then(|value| parse_hex_address(value))
                        .or_else(|| row.get(2).and_then(|value| parse_hex_address(value)))
                });
                if let Some(base) = base
                    && cells
                        .get(1)
                        .is_some_and(|value| value.trim().eq_ignore_ascii_case("TEB64"))
                {
                    return Some(base);
                }
                let offset = cells.first().and_then(|value| parse_hex_address(value));
                if let (Some(base), Some(offset)) = (base, offset) {
                    return Some(base.wrapping_add(offset));
                }
                if let Some(base) = base
                    && cells
                        .first()
                        .is_some_and(|value| value.trim().eq_ignore_ascii_case("TEB64"))
                {
                    return Some(base);
                }
            }
        }
        cells.get(2).and_then(|value| parse_hex_address(value))
    }

    pub(super) fn handle_thread_info_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        match label {
            "编辑内存" => {
                let Some((pid, _, _)) = thread_host(host) else {
                    return true;
                };
                let address = self.thread_info_edit_address(host, cells);
                self.open_memrw_at(ui, Some(pid), address);
            }
            "复制全部数据" => {
                if let Some((_, rows)) = self.thread_info_data(host) {
                    let text = rows
                        .iter()
                        .map(|row| row.join("\t"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.copy_text(text);
                    self.notify_toast(Some(ToastMessage::info(t!("copied_to_clipboard").to_string())));
                } else {
                    let text = self.project_host_row_text(host, cells);
                    ui.copy_text(text);
                    self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
                }
            }
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let Some((headers, rows)) = self.thread_info_data(host) else {
                    log::warn!("Thread information not found");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("thread_information_not_found_process_may_03e32356").to_string(),
                    )));
                    return true;
                };
                let (pid, tid, tab) = thread_host(host).unwrap_or((0, 0, 0));
                self.pending_proc_export = Some((format.to_owned(), headers, rows));
                let title = t!("export_data").to_string();
                let filter_name = match format {
                    "json" => "JSON",
                    "txt" => "TXT",
                    _ => "HTML",
                };
                ui.show_file_dialog(
                    "proc-export",
                    FileDialog::save_file()
                        .title(title)
                        .filter(filter_name, &[format])
                        .file_name(format!("thread-{pid}-{tid}-{tab}.{format}")),
                );
            }
            "反汇编地址" => {
                let Some((pid, _, _)) = thread_host(host) else {
                    return true;
                };
                let address = cells.get(1).and_then(|value| parse_hex_address(value));
                self.open_memrw_disasm(ui, Some(pid), address);
            }
            "加载符号" => {
                let Some((pid, tid, tab)) = thread_host(host) else {
                    return true;
                };
                if tab == 3 {
                    self.load_thread_stack_symbols_async(pid, tid);
                }
            }
            "不显示系统模块" => {
                self.thread_hide_system_module = !self.thread_hide_system_module;
                self.save_config();
                self.notify_toast(Some(ToastMessage::info(
                    t!(if self.thread_hide_system_module {
                        "system_modules_hidden"
                    } else {
                        "system_modules_shown"
                    })
                    .to_string(),
                )));
            }
            "扫描文件" => {
                let path = cells
                    .get(3)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .unwrap_or_default()
                    .to_owned();
                self.ctx_scan_file(&path);
            }
            "定位到文件管理" => {
                let path = cells
                    .get(3)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .unwrap_or_default();
                self.locate_in_file_manager(path);
            }
            "定位到资源管理器" => {
                let path = cells
                    .get(3)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .unwrap_or_default()
                    .to_owned();
                self.ctx_show_in_explorer(&path);
            }
            "属性" => {
                let path = cells
                    .get(3)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .unwrap_or_default()
                    .to_owned();
                self.ctx_show_file_properties(&path);
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn module_rows_for_pid(
        &self,
        pid: u32,
        mut table: crate::domain::process_details::DetailTable,
    ) -> crate::domain::process_details::DetailTable {
        use crate::domain::process_details::{
            MODULE_COL_PATH, MODULE_COL_SIGNATURE_STATUS, MODULE_COL_SIGNER,
        };
        let mut classes = Vec::new();
        for (index, row) in table.rows.iter_mut().enumerate() {
            let Some(path) = row.get(MODULE_COL_PATH) else {
                continue;
            };
            let key = (pid, signature::normalize_signature_path(path));
            if let Some(result) = self.module_signature_overrides.get(&key) {
                if row.len() <= MODULE_COL_SIGNER {
                    row.resize(MODULE_COL_SIGNER + 1, String::new());
                }
                row[MODULE_COL_SIGNATURE_STATUS] = tr(result.status.label_zh()).into_owned();
                row[MODULE_COL_SIGNER] = result
                    .signer
                    .clone()
                    .filter(|signer| !signer.trim().is_empty())
                    .unwrap_or_else(|| "-".into());
                classes.push((index, result.status.cell_class()));
            }
        }
        for (index, class) in classes {
            table.set_cell_class(index, MODULE_COL_SIGNATURE_STATUS, Some(class));
        }
        table
    }

    fn open_oep_compare_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        path: &str,
        base: u64,
        name: String,
    ) {
        let comparison = crate::windows::process::process_ops::compare_module_oep(pid, base, path);
        let title = format!("{} - PID {pid} - {name}", t!("oep_compare"));
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::OepCompare {
                pid,
                name,
                base,
                comparison: Box::new(comparison),
            },
        );
    }

    fn open_dump_module_pe_dialog(&mut self, ui: &mut Ui<'_>, pid: u32, base: u64, name: String) {
        self.next_dialog_id += 1;
        let dialog_key = format!("dump-pe-{}", self.next_dialog_id);
        let title = format!(
            "{} - PID {pid} - {} @ 0x{base:X}",
            t!("dump_module_pe_dialog"),
            if name.trim().is_empty() {
                "-"
            } else {
                name.trim()
            }
        );
        self.open_page_dialog(
            ui,
            title,
            crate::ui::windows::PageDialog::DumpModulePe(DumpPeState {
                pid,
                base,
                name,
                dialog_key,
                layout: 0,
                fix_imports: false,
                fix_relocs: false,
                saving: false,
                status: String::new(),
                status_ok: true,
                job: None,
            }),
        );
    }

    pub(super) fn module_table_data(
        &mut self,
        pid: u32,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        self.ensure_process_scope(
            pid,
            crate::domain::process_details::ProcessDetailsScope::MODULES,
        );
        let details = self.proc_details.get(&pid)?;
        let mut table = self.module_rows_for_pid(pid, details.modules.as_ref().clone());
        if self.module_hide_system_module {
            table.retain_rows(|_, row| {
                !crate::ui::windows::process_properties::is_system_module_row(row)
            });
        }
        let headers = table
            .columns
            .iter()
            .map(|(title, _)| tr(title).into_owned())
            .collect();
        Some((headers, table.rows))
    }

    pub(crate) fn store_module_signature_results(
        &mut self,
        pid: u32,
        results: &[signature::SignatureBatchItem],
    ) {
        for item in results {
            let key = (pid, signature::normalize_signature_path(&item.path));
            self.module_signature_overrides
                .insert(key, item.result.clone());
        }
        if !results.is_empty() {
            self.module_signature_overrides_revision =
                self.module_signature_overrides_revision.wrapping_add(1);
        }
    }

    pub(super) fn handle_module_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        let Some(pid) = prop_pid(host) else {
            return false;
        };
        let params = ActionParams::new(cells);
        let base = params.optional_address(2);
        let path = params.cell(4);
        let path = if path == "-" { "" } else { path };
        let name = cells.get(1).cloned().unwrap_or_default();
        match label {
            "查看内存" => {
                if !self.ui_guard(label, params.require_address(2, "模块基址").map(|_| ())) {
                    return true;
                }
                self.open_memrw_at(ui, Some(pid), base);
            }
            "搜索模块内存" => {
                self.navigate_to_page(1);
                self.kernel_tab = 7;
                if self.kernel_north.len() > 7 {
                    self.kernel_north[7] = 3;
                }
            }
            "扫描模块映像" => {
                let size = cells
                    .get(3)
                    .and_then(|value| parse_hex_address(value))
                    .unwrap_or(0);
                let check = if base.is_some() || !path.is_empty() {
                    Ok(())
                } else {
                    Err(crate::application::error::ValidationError::message(
                        "缺少模块基址或路径",
                    ))
                };
                if !self.ui_guard(label, check) {
                    return true;
                }
                if let Some(base) = base {
                    self.open_module_scan(pid, base, size);
                } else {
                    self.open_scan_path(PathBuf::from(path));
                }
            }
            "转储模块PE" => {
                if !self.ui_guard(label, params.require_address(2, "模块基址").map(|_| ())) {
                    return true;
                }
                let base = base.unwrap_or(0);
                self.open_dump_module_pe_dialog(ui, pid, base, name);
            }
            "OEP对比" => {
                let Some(base) = base.filter(|base| *base != 0) else {
                    self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                    return true;
                };
                if path.is_empty() {
                    self.notify_toast(Some(ToastMessage::warn(t!("no_module_path").to_string())));
                    return true;
                }
                self.open_oep_compare_dialog(ui, pid, path, base, paths_file_name(path));
            }
            "卸载模块" => {
                if !self.ui_guard(label, params.require_address(2, "模块基址").map(|_| ())) {
                    return true;
                }
                let base = base.unwrap_or(0);
                let request = crate::application::process::ModuleUnloadRequest::new(pid, base)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "process_properties",
                        entry: "module_menu",
                    });
                if self.execute_user(Ok(request)).completed().is_some() {
                    self.refresh_process_tab(pid, 2);
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {}",
                        t!("module_unloaded"),
                        if name.is_empty() {
                            format!("0x{base:X}")
                        } else {
                            name
                        }
                    ))));
                }
            }
            "远程线程注入" => {
                self.pending_inject_pid = Some(pid);
                let title = t!("remote_thread_injection").to_string();
                ui.show_file_dialog(
                    "proc-inject-dll",
                    FileDialog::open_file().title(title).filter("DLL", &["dll"]),
                );
            }
            "校验签名" => {
                if !self.ui_guard(label, params.require_text(4, "模块路径").map(|_| ())) {
                    return true;
                }
                self.submit_signature_verification(pid, vec![path.to_owned()], true);
            }
            "校验所有签名" => {
                self.ensure_process_scope(
                    pid,
                    crate::domain::process_details::ProcessDetailsScope::MODULES,
                );
                let mut seen = std::collections::HashSet::new();
                let mut paths = Vec::new();
                if let Some(details) = self.proc_details.get(&pid) {
                    for row in &details.modules.rows {
                        if let Some(path) = row.get(4) {
                            let path = path.trim();
                            if !path.is_empty()
                                && path != "-"
                                && seen.insert(path.to_ascii_lowercase())
                            {
                                paths.push(path.to_owned());
                            }
                        }
                    }
                }
                self.submit_signature_verification(pid, paths, false);
            }
            "不显示系统模块" => {
                self.module_hide_system_module = !self.module_hide_system_module;
                self.save_config();
                self.notify_toast(Some(ToastMessage::info(
                    t!(if self.module_hide_system_module {
                        "system_modules_hidden"
                    } else {
                        "system_modules_shown"
                    })
                    .to_string(),
                )));
            }
            "扫描文件" => {
                self.ctx_scan_file(&path);
            }
            "定位到文件管理" => {
                self.locate_in_file_manager(&path);
            }
            "定位到资源管理器" => {
                self.ctx_show_in_explorer(&path);
            }
            "复制全部数据" => {
                if let Some((headers, rows)) = self.module_table_data(pid) {
                    let (_, rows) = self.project_host_table(host, headers, rows);
                    let text = rows
                        .iter()
                        .map(|row| row.join("\t"))
                        .collect::<Vec<_>>()
                        .join("\n");
                    ui.copy_text(text);
                    self.notify_toast(Some(ToastMessage::info(t!("copied_to_clipboard").to_string())));
                } else {
                    let text = self.project_host_row_text(host, cells);
                    ui.copy_text(text);
                    self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
                }
            }
            "导出json" | "导出txt" | "导出html" => {
                let format = match label {
                    "导出json" => "json",
                    "导出txt" => "txt",
                    _ => "html",
                };
                let Some((headers, rows)) = self.module_table_data(pid) else {
                    log::warn!("Cannot obtain process path");
                    self.notify_toast(Some(ToastMessage::warn(
                        t!("cannot_obtain_process_path").to_string(),
                    )));
                    return true;
                };
                let (headers, rows) = self.project_host_table(host, headers, rows);
                self.pending_proc_export = Some((format.to_owned(), headers, rows));
                let title = t!("export_data").to_string();
                let filter_name = match format {
                    "json" => "JSON",
                    "txt" => "TXT",
                    _ => "HTML",
                };
                ui.show_file_dialog(
                    "proc-export",
                    FileDialog::save_file()
                        .title(title)
                        .filter(filter_name, &[format])
                        .file_name(format!("modules.{format}")),
                );
            }
            _ => return false,
        }
        true
    }
}
