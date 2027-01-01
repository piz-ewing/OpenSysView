//! 表格上下文菜单统一分发与通用动作。

use super::*;

mod kernel;
mod memory;
mod network;
mod process;
mod scanner;
mod storage;

fn driver_memory_range(menu_key: &str, cells: &[String]) -> Option<(u64, u64)> {
    let (address_col, size_col) = if menu_key == "k_unloaded" {
        (1, 2)
    } else {
        (2, 3)
    };
    let base = cells
        .get(address_col)
        .and_then(|value| parse_hex_address(value))
        .filter(|address| *address != 0)?;
    let size = cells
        .get(size_col)
        .and_then(|value| parse_hex_address(value))
        .unwrap_or(0);
    Some((base, size))
}

impl App {
    pub(crate) fn copy_table_rows(&mut self, ui: &mut Ui<'_>, rows: &[Vec<String>]) {
        let text = rows
            .iter()
            .map(|row| row.join("\t"))
            .collect::<Vec<_>>()
            .join("\n");
        ui.copy_text(text);
        self.notify_toast(Some(ToastMessage::info(t!("copied_to_clipboard").to_string())));
    }

    pub(crate) fn export_table_rows(
        &mut self,
        ui: &mut Ui<'_>,
        format: &str,
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
        file_stem: &str,
        title: &str,
    ) {
        let (filter_name, extension) = match format {
            "json" => ("JSON", "json"),
            "txt" => ("TXT", "txt"),
            _ => ("HTML", "html"),
        };
        self.pending_proc_export = Some((format.to_owned(), headers, rows));
        self.pending_proc_export_title = Some(title.to_owned());
        ui.show_file_dialog(
            "proc-export",
            FileDialog::save_file()
                .title(t!("export_data").to_string())
                .filter(filter_name, &[extension])
                .file_name(format!("{file_stem}.{extension}")),
        );
    }

    pub(crate) fn static_table_export_data(
        &self,
        host: &str,
    ) -> Option<(Vec<String>, Vec<Vec<String>>)> {
        let key = self.data.table_key_for(host)?;
        let def = self.data.tables.get(key)?;
        let layout_key = table_layout_key(host);
        let visible = visible_column_sources(self, &layout_key, def.cols.len());
        let headers = visible
            .iter()
            .filter_map(|&source| def.cols.get(source))
            .map(|col| tr(&col.t).into_owned())
            .collect();
        let project = |cells: &[String]| -> Vec<String> {
            visible
                .iter()
                .filter_map(|&source| cells.get(source).cloned())
                .collect()
        };
        let rows = if let Some(nodes) = &def.tree_nodes {
            fn collect(
                nodes: &[TreeNode],
                out: &mut Vec<Vec<String>>,
                project: &impl Fn(&[String]) -> Vec<String>,
            ) {
                for node in nodes {
                    out.push(project(&node.cells));
                    if let Some(children) = &node.children {
                        collect(children, out, project);
                    }
                }
            }
            let mut flat = Vec::new();
            collect(nodes, &mut flat, &project);
            flat
        } else {
            def.rows.iter().map(|row| project(row)).collect()
        };
        Some((headers, rows))
    }

    pub(crate) fn context_pid(&self, host: &str, cells: &[String], menu_key: &str) -> Option<u32> {
        if let Some(pid) = prop_pid(host).or_else(|| thread_pid(host)) {
            return Some(pid);
        }
        if let Some(key) = self.data.table_key_for(host)
            && let Some(def) = self.data.tables.get(key)
            && let Some(col) = def.cols.iter().position(|col| {
                let title = col.t.trim().to_ascii_lowercase();
                matches!(
                    title.as_str(),
                    "pid" | "进程id" | "进程 id" | "进程标识" | "process id" | "processid"
                )
            })
            && let Some(pid) = cells.get(col).and_then(|value| parse_pid_cell(value))
        {
            return Some(pid);
        }
        if (menu_key.starts_with("scan_") || menu_key == "headers")
            && let Some((pid, _, _)) = self.scan_mem_target()
        {
            return Some(pid);
        }
        None
    }

    pub(crate) fn handle_table_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        label: &str,
        row_key: Option<&str>,
        cells: Option<&[String]>,
        hovered_col: usize,
    ) {
        let canonical = crate::ui::controls::menu::canonical_action_label(label);
        let label = canonical.as_str();
        let cells = cells.unwrap_or(&[]);
        let row_check = if action_independent_of_row(label) {
            Ok(())
        } else {
            ActionParams::new(cells).require_any()
        };
        if !self.ui_guard(label, row_check) {
            return;
        }
        if menu_key == "k_monitor"
            && self.handle_monitor_ctx(ui, host, label, row_key, cells, hovered_col)
        {
            return;
        }
        if menu_key == "k_symbol_repo" {
            self.handle_symbol_repo_ctx(ui, label, cells);
            return;
        }
        if matches!(
            menu_key,
            "k_callback"
                | "k_objcallback"
                | "k_filter"
                | "k_minifilter"
                | "k_wfpfilters"
                | "k_wfpCallouts"
                | "k_timer"
                | "k_thread"
        ) && self.handle_notify_ctx(ui, host, menu_key, label, cells)
        {
            return;
        }
        if menu_key == "k_hotkey" && self.handle_hotkey_ctx(label, cells) {
            return;
        }
        if matches!(menu_key, "k_ssdt" | "k_idt" | "k_gdt")
            && self.handle_io_ctx(ui, host, menu_key, label, cells)
        {
            return;
        }
        if matches!(menu_key, "k_objtypes" | "k_objsections")
            && self.handle_object_ctx(ui, menu_key, label, cells)
        {
            return;
        }
        if label == "刷新" && matches!(menu_key, "k_drvdevices" | "k_drvdispatch") {
            self.refresh_driver_info(host, menu_key == "k_drvdispatch");
            return;
        }
        if matches!(menu_key, "k_drvdevices" | "k_drvdispatch")
            && self.handle_driver_info_ctx(ui, host, menu_key, label, cells)
        {
            return;
        }
        if menu_key == "k_minifilterOps"
            && self.handle_minifilter_ops_ctx(ui, host, label, cells)
        {
            return;
        }
        if menu_key == "k_netdispatch" && self.handle_net_dispatch_ctx(ui, host, label, cells) {
            return;
        }
        if menu_key == "k_ndis" && self.handle_ndis_ctx(ui, host, label, cells) {
            return;
        }
        if menu_key == "k_spi" && self.handle_spi_ctx(ui, label, cells) {
            return;
        }
        if menu_key == "tool_list" && self.handle_tool_ctx(ui, label, cells) {
            return;
        }
        if matches!(
            menu_key,
            "k_guihook" | "k_guiwindow" | "k_guihandle" | "k_atom"
        ) && self.handle_gui_ctx(ui, host, menu_key, label, cells)
        {
            return;
        }
        if matches!(
            menu_key,
            "k_memstats" | "k_memlayout" | "k_addrtrans" | "k_memsearch"
        ) && self.handle_memory_ctx(ui, menu_key, label, cells)
        {
            return;
        }
        if matches!(menu_key, "k_driver" | "k_unloaded") {
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "查看设备列表" | "查看IO派遣函数" => {
                    let action = if label == "查看IO派遣函数" {
                        KernelAction::ViewDriverIoDispatch
                    } else {
                        KernelAction::ViewDriverDevices
                    };
                    if self.ui_guard_driver_info(cells, action) {
                        self.open_driver_info(ui, cells, action);
                    }
                    return;
                }
                "查看内存" | "Dump内存" | "扫描模块内存" | "编辑内存" | "转存到文件"
                | "定位内存" | "转储驱动PE" => {
                    let range = driver_memory_range(menu_key, cells);
                    let address = range.map(|(base, _)| base);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "驱动基址").map(|_| ()),
                    ) {
                        return;
                    }
                    let (base, size) = range.unwrap_or((0, 0));
                    match label {
                        "扫描模块内存" => self.open_module_scan(0, base, size),
                        "Dump内存" | "转存到文件" => {
                            self.open_kernel_memory_range(ui, Some(base), Some(size), 0);
                        }
                        _ => self.open_kernel_memory(ui, Some(base), 0),
                    }
                    return;
                }
                "卸载驱动" | "删除驱动" if menu_key == "k_driver" => {
                    let path = cells.get(4).cloned().unwrap_or_default();
                    let action = if label == "卸载驱动" {
                        crate::application::kernel::DriverAction::UnloadByPath { path }
                    } else {
                        crate::application::kernel::DriverAction::DeleteByPath { path }
                    };
                    let request = crate::application::kernel::DriverActionRequest::new(action)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "driver",
                            entry: "context_menu",
                        });
                    if let Some(crate::application::kernel::DriverActionOutput::Text(service)) =
                        self.execute_user(Ok(request)).completed()
                    {
                        log::info!("Driver uninstall/delete completed");
                        self.last_refreshed_kernel = None;
                        self.notify_toast(Some(ToastMessage::info(format!("{}: {}", tr(label), service))));
                    }
                    return;
                }
                "转到注册表" if menu_key == "k_driver" => {
                    let path = cells.get(4).cloned().unwrap_or_default();
                    let request = crate::application::kernel::DriverActionRequest::new(
                        crate::application::kernel::DriverAction::FindServiceForPath { path },
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "driver",
                        entry: "context_menu",
                    });
                    if let Some(crate::application::kernel::DriverActionOutput::Text(service)) =
                        self.execute_user(Ok(request)).completed()
                    {
                        let key = format!(
                            r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\{service}"
                        );
                        self.navigate_reg_path(&key);
                        self.open_storage_tab(1);
                    }
                    return;
                }
                "扫描文件" => {
                    let path = cells.get(4).map(|value| value.trim()).unwrap_or("");
                    self.ctx_scan_file(path);
                    return;
                }
                "定位到文件管理" => {
                    let path = cells.get(4).map(|value| value.trim()).unwrap_or_default();
                    self.locate_in_file_manager(path);
                    return;
                }
                "定位到资源管理器" => {
                    if let Some(path) = cells.get(4).filter(|value| !value.trim().is_empty()) {
                        let request = crate::application::shell::OpenShellRequest::new(
                            crate::application::shell::ShellOpenTarget::Explorer(
                                path.trim().to_owned(),
                            ),
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "kernel",
                                entry: "context_menu",
                            },
                        );
                        if self.execute_user(Ok(request)).completed().is_some() {
                            self.notify_toast(Some(ToastMessage::info(format!(
                                "{}: {}",
                                t!("located_in_explorer"),
                                path.trim()
                            ))));
                        }
                    }
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_port" {
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "动态刷新（1秒）" => {
                    self.network_auto_refresh = !self.network_auto_refresh;
                    self.network_refresh_due = None;
                    self.save_config();
                    return;
                }
                "结束进程" => {
                    if let Some(pid) = cells
                        .get(8)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                    {
                        let request =
                            crate::application::process::ProcessTerminateRequest::new(pid)
                                .with_origin(crate::application::operation::UiOrigin {
                                    page: "process",
                                    entry: "context_menu",
                                });
                        if self.execute_user(Ok(request)).completed().is_some() {
                            log::info!("Terminated process");
                            self.notify_toast(Some(ToastMessage::info(format!("{}: {pid}", label))));
                            self.last_refreshed_kernel = None;
                        }
                    }
                    return;
                }
                "关闭连接" => {
                    let protocol = cells.first().map(|value| value.trim()).unwrap_or("");
                    let local = cells.get(1).map(|value| value.trim()).unwrap_or("");
                    let remote = cells.get(2).map(|value| value.trim()).unwrap_or("");
                    if !protocol.eq_ignore_ascii_case("TCP") {
                        log::warn!("Close connection supports IPv4 TCP only");
                        self.notify_toast(Some(ToastMessage::warn(
                            "关闭连接目前仅支持 IPv4 TCP 连接".to_string(),
                        )));
                        return;
                    }
                    let request =
                        crate::application::network::CloseTcpConnectionRequest::new(local, remote)
                            .with_origin(crate::application::operation::UiOrigin {
                                page: "network",
                                entry: "context_menu",
                            });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::info!("Closed TCP connection");
                        self.notify_toast(Some(ToastMessage::info(format!(
                            "{}: {local} -> {remote}",
                            tr(label)
                        ))));
                        self.last_refreshed_kernel = None;
                    }
                    return;
                }
                "转到进程" => {
                    if let Some(pid) = cells
                        .get(8)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                    {
                        self.select_process_pid(pid);
                    }
                    return;
                }
                "扫描文件" => {
                    let path = cells.get(9).map(|value| value.trim()).unwrap_or("");
                    self.ctx_scan_file(path);
                    return;
                }
                "定位到文件管理" => {
                    let path = cells.get(9).map(|value| value.trim()).unwrap_or_default();
                    self.locate_in_file_manager(path);
                    return;
                }
                "定位到资源管理器" => {
                    if let Some(path) = cells.get(9).filter(|value| !value.trim().is_empty()) {
                        let request = crate::application::shell::OpenShellRequest::new(
                            crate::application::shell::ShellOpenTarget::Explorer(
                                path.trim().to_owned(),
                            ),
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "kernel",
                                entry: "context_menu",
                            },
                        );
                        let _ = self.execute_user(Ok(request));
                    }
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_route" {
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "添加路由" => {
                    let state = EditRouteState::blank();
                    let title = t!("add_route").to_string();
                    self.open_route_dialog(ui, state, &title);
                    return;
                }
                "复制路由" => {
                    let state = EditRouteState::copy_from_cells(cells);
                    let title = t!("add_route").to_string();
                    self.open_route_dialog(ui, state, &title);
                    return;
                }
                "编辑路由" => {
                    let mut state = EditRouteState::from_cells(cells);
                    state.was_disabled = self.route_is_disabled(cells);
                    let title = t!("edit_route").to_string();
                    self.open_route_dialog(ui, state, &title);
                    return;
                }
                "禁用路由" => {
                    if cells.is_empty() || self.route_is_disabled(cells) {
                        return;
                    }
                    let destination = cells.get(1).cloned().unwrap_or_default();
                    let mask = cells.get(2).cloned().unwrap_or_default();
                    let gateway = cells.get(3).cloned().unwrap_or_default();
                    let interface_index = cells
                        .get(4)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    let metric = cells
                        .get(6)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    if destination.is_empty() || interface_index == 0 {
                        return;
                    }
                    let request = crate::application::network::RouteDeleteRequest::new(
                        destination.trim(),
                        mask.trim(),
                        gateway.trim(),
                        interface_index,
                        metric,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "network",
                        entry: "context_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        self.route_disabled.push(cells.to_vec());
                        log::info!("Route disabled");
                        self.notify_toast(Some(ToastMessage::info(t!("route_disabled_msg").to_string())));
                        self.route_refresh_disabled_style();
                        self.last_refreshed_kernel = None;
                    }
                    return;
                }
                "恢复路由" => {
                    let Some(position) = self.route_disabled_position(cells) else {
                        return;
                    };
                    let entry = self.route_disabled[position].clone();
                    let destination = entry.get(1).cloned().unwrap_or_default();
                    let mask = entry.get(2).cloned().unwrap_or_default();
                    let gateway = entry.get(3).cloned().unwrap_or_default();
                    let interface_index = entry
                        .get(4)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    let metric = entry
                        .get(6)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    let persistent = entry
                        .get(7)
                        .is_some_and(|value| matches!(value.trim(), "1" | "是" | "永久" | "持久"));
                    if destination.is_empty() || interface_index == 0 {
                        return;
                    }
                    let request = crate::application::network::RouteAddRequest::new(
                        destination.trim(),
                        mask.trim(),
                        gateway.trim(),
                        interface_index,
                        metric,
                        persistent,
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "network",
                        entry: "context_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        if position < self.route_disabled.len() {
                            self.route_disabled.remove(position);
                        }
                        log::info!("Route restored");
                        self.notify_toast(Some(ToastMessage::info(t!("route_restored_msg").to_string())));
                        self.route_refresh_disabled_style();
                        self.last_refreshed_kernel = None;
                    }
                    return;
                }
                "删除路由" => {
                    let destination = cells.get(1).cloned().unwrap_or_default();
                    let mask = cells.get(2).cloned().unwrap_or_default();
                    let gateway = cells.get(3).cloned().unwrap_or_default();
                    let interface_index = cells
                        .get(4)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    let metric = cells
                        .get(6)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                        .unwrap_or(0);
                    if interface_index == 0 {
                        return;
                    }
                    self.show_confirm_dialog(
                        ui,
                        t!("delete").to_string(),
                        format!(
                            "{}: {} / {} via {}",
                            t!("delete"),
                            destination,
                            mask,
                            gateway
                        ),
                        crate::app::PendingDialogAction::DeleteRoute {
                            destination,
                            mask,
                            gateway,
                            interface_index,
                            metric,
                        },
                    );
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_firewall" {
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "添加规则" => {
                    let state = EditFirewallState::blank();
                    let title = t!("add_firewall_rule").to_string();
                    self.open_firewall_dialog(ui, state, &title);
                    return;
                }
                "编辑规则" => {
                    let state = EditFirewallState::from_cells(cells);
                    let title = t!("edit_firewall_rule").to_string();
                    self.open_firewall_dialog(ui, state, &title);
                    return;
                }
                "删除规则" => {
                    let name = cells.first().cloned().unwrap_or_default();
                    if name.is_empty() {
                        return;
                    }
                    self.show_confirm_dialog(
                        ui,
                        t!("delete").to_string(),
                        format!("{}: {name}", t!("delete")),
                        crate::app::PendingDialogAction::DeleteFirewallRule { name },
                    );
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_kdebugcb" {
            let params = ActionParams::new(cells);
            match label {
                "移除回调" => {
                    use crate::domain::kernel_columns::debug_callbacks;
                    let check = params
                        .require_text(debug_callbacks::ENTRY, "回调入口")
                        .and_then(|_| params.require_text(debug_callbacks::KIND, "回调类型"))
                        .map(|_| ());
                    if !self.ui_guard(label, check) {
                        return;
                    }
                    let action = if host == "table-kdebugExceptions" {
                        NotifyAction::RemoveExceptionCallback
                    } else {
                        NotifyAction::RemoveDebugCallback
                    };
                    self.submit_notify_action(cells, action);
                    return;
                }
                "反汇编地址" => {
                    let address = params.optional_address(0);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return;
                    }
                    self.open_kernel_memory(ui, address, 1);
                    return;
                }
                "扫描文件" => {
                    self.ctx_scan_file(params.cell(2));
                    return;
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(params.cell(2));
                    return;
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(params.cell(2));
                    return;
                }
                "属性" => {
                    self.ctx_show_file_properties(params.cell(2));
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_av" && matches!(label, "启用" | "禁用") {
            let name = cells.first().map(String::as_str).unwrap_or("");
            let path = cells.get(5).map(String::as_str).unwrap_or("");
            if !crate::windows::security::security::is_microsoft_defender_product(name, path) {
                log::warn!("Only Microsoft Defender real-time protection can be controlled here");
                self.notify_toast(Some(ToastMessage::warn(
                    t!("av_only_defender_controllable").to_string(),
                )));
                return;
            }
            if label == "启用" {
                self.submit_defender_action(
                    crate::windows::security::security::DefenderAction::Realtime(true),
                );
            } else {
                self.show_confirm_dialog(
                    ui,
                    t!("defender_control").to_string(),
                    t!("av_disable_defender_confirm").to_string(),
                    crate::app::PendingDialogAction::DefenderRealtime(false),
                );
            }
            return;
        }
        if menu_key == "k_defender_excl" {
            let path = cells.first().map(String::as_str).unwrap_or("");
            match label {
                "刷新" => {
                    self.refresh_defender_exclusions();
                    return;
                }
                "添加目录" => {
                    ui.show_file_dialog(
                        "def-excl-folder",
                        FileDialog::open_folder().title(t!("select_folder").to_string()),
                    );
                    return;
                }
                "排除所有固定磁盘" => {
                    self.add_all_fixed_defender_drive_exclusions();
                    return;
                }
                "删除所选" => {
                    if !path.trim().is_empty() {
                        self.remove_defender_exclusion_paths(&[path.trim().to_owned()]);
                    }
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_av"
            || menu_key == "k_update"
            || menu_key == "k_defender"
            || menu_key == "k_kplugins"
            || menu_key == "k_kdebugcb"
        {
            match label {
                "刷新" => {
                    if menu_key == "k_kplugins" {
                        self.k_plugins_scan_key.clear();
                    }
                    if menu_key == "k_defender" {
                        self.refresh_defender_processes();
                    } else {
                        self.last_refreshed_kernel = None;
                    }
                    return;
                }
                "转到服务" => {
                    self.open_kernel_pane("startup", "services");
                    return;
                }
                "扫描文件" if menu_key == "k_kplugins" => {
                    let path = cells.get(4).map(|value| value.trim()).unwrap_or("");
                    self.ctx_scan_file(path);
                    return;
                }
                "属性" if menu_key == "k_kplugins" => {
                    let path = cells.get(4).map(|value| value.trim()).unwrap_or("");
                    self.ctx_show_file_properties(path);
                    return;
                }
                "定位到文件管理" if menu_key == "k_kplugins" => {
                    let path = cells.get(4).map(|value| value.trim()).unwrap_or_default();
                    self.locate_in_file_manager(path);
                    return;
                }
                "定位到资源管理器" if menu_key == "k_kplugins" => {
                    let path = cells.get(4).map(|value| value.trim()).unwrap_or_default();
                    self.ctx_show_in_explorer(path);
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_service" {
            let name = cells.first().map(|value| value.trim()).unwrap_or("");
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "启动服务" | "停止服务" | "重启服务" | "设置为Auto" | "设置为Demand"
                | "禁用服务" | "删除服务" => {
                    if name.is_empty() {
                        return;
                    }
                    if label == "删除服务" {
                        self.show_confirm_dialog(
                            ui,
                            t!("delete").to_string(),
                            format!("{}: {name}", t!("delete")),
                            crate::app::PendingDialogAction::DeleteService {
                                name: name.to_owned(),
                            },
                        );
                        return;
                    }
                    use crate::application::storage::{ServiceAction, ServiceActionRequest};
                    let action = match label {
                        "启动服务" => ServiceAction::Start,
                        "停止服务" => ServiceAction::Stop,
                        "重启服务" => ServiceAction::Restart,
                        "设置为Auto" => ServiceAction::SetStartType(
                            crate::windows::security::services::start_type_auto(),
                        ),
                        "设置为Demand" => ServiceAction::SetStartType(
                            crate::windows::security::services::start_type_demand(),
                        ),
                        _ => ServiceAction::SetStartType(
                            crate::windows::security::services::start_type_disabled(),
                        ),
                    };
                    let request = ServiceActionRequest::new(action, name.to_owned()).with_origin(
                        crate::application::operation::UiOrigin {
                            page: "service",
                            entry: "context_menu",
                        },
                    );
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::info!("Service action completed");
                        self.notify_toast(Some(ToastMessage::info(format!("{}: {name}", tr(label)))));
                        self.last_refreshed_kernel = None;
                    }
                    return;
                }
                "转到进程" => {
                    if let Some(pid) = cells
                        .get(5)
                        .and_then(|value| value.trim().parse::<u32>().ok())
                    {
                        self.select_process_pid(pid);
                    }
                    return;
                }
                "转到注册表" => {
                    if !name.is_empty() {
                        let path = format!(
                            "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{name}"
                        );
                        self.navigate_reg_path(&path);
                        self.open_storage_tab(1);
                    }
                    return;
                }
                "转到服务管理" => {
                    let request = crate::application::shell::OpenShellRequest::new(
                        crate::application::shell::ShellOpenTarget::SystemConsole(
                            "services.msc".to_owned(),
                        ),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "service",
                        entry: "context_menu",
                    });
                    let _ = self.execute_user(Ok(request));
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_task" {
            let path = cells.first().map(|value| value.trim()).unwrap_or("");
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "运行任务" | "停止任务" | "重启任务" | "启用任务" | "禁用任务" | "删除任务" =>
                {
                    if path.is_empty() {
                        return;
                    }
                    if label == "删除任务" {
                        self.show_confirm_dialog(
                            ui,
                            t!("delete").to_string(),
                            format!("{}: {path}", t!("delete")),
                            crate::app::PendingDialogAction::DeleteTask {
                                path: path.to_owned(),
                            },
                        );
                        return;
                    }
                    use crate::application::storage::{TaskAction, TaskActionRequest};
                    let action = match label {
                        "运行任务" => TaskAction::Run,
                        "停止任务" => TaskAction::Stop,
                        "重启任务" => TaskAction::Restart,
                        "启用任务" => TaskAction::SetEnabled(true),
                        _ => TaskAction::SetEnabled(false),
                    };
                    let request = TaskActionRequest::new(action, path.to_owned()).with_origin(
                        crate::application::operation::UiOrigin {
                            page: "task",
                            entry: "context_menu",
                        },
                    );
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::info!("Scheduled task action completed");
                        self.notify_toast(Some(ToastMessage::info(format!("{}: {path}", tr(label)))));
                        self.last_refreshed_kernel = None;
                    }
                    return;
                }
                "转到计划任务" => {
                    let request = crate::application::shell::OpenShellRequest::new(
                        crate::application::shell::ShellOpenTarget::SystemConsole(
                            "taskschd.msc".to_owned(),
                        ),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "task",
                        entry: "context_menu",
                    });
                    let _ = self.execute_user(Ok(request));
                    return;
                }
                "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性" => {
                    let command = cells.get(4).map(|value| value.trim()).unwrap_or("");
                    let target = crate::windows::security::startup::executable_target(command);
                    let path = if target.is_empty() {
                        command
                    } else {
                        target.as_str()
                    };
                    match label {
                        "扫描文件" => self.ctx_scan_file(path),
                        "定位到文件管理" => self.locate_in_file_manager(path),
                        "定位到资源管理器" => self.ctx_show_in_explorer(path),
                        _ => self.ctx_show_file_properties(path),
                    }
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_startup" {
            let id = row_key.unwrap_or("");
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "删除启动项" => {
                    if id.starts_with("startup|") {
                        self.show_confirm_dialog(
                            ui,
                            t!("delete").to_string(),
                            t!("delete").to_string(),
                            crate::app::PendingDialogAction::DeleteStartupItem {
                                id: id.to_owned(),
                            },
                        );
                    }
                    return;
                }
                "转到启动项" => {
                    let target = crate::windows::security::startup::startup_registry_target(id)
                        .or_else(|| crate::windows::security::startup::startup_group_target(id));
                    if let Some((path, value)) = target {
                        self.navigate_reg_path(&path);
                        if let Some(value) = value {
                            let default_name = t!("registry_default_value").to_string();
                            let wanted = if value.is_empty() {
                                default_name
                            } else {
                                value
                            };
                            self.request_table_selection("table-regValues", wanted);
                        }
                        self.open_storage_tab(1);
                    } else if let Some(path) =
                        crate::windows::security::startup::startup_file_path(id)
                    {
                        let request = crate::application::shell::OpenShellRequest::new(
                            crate::application::shell::ShellOpenTarget::Explorer(path),
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "startup",
                                entry: "context_menu",
                            },
                        );
                        let _ = self.execute_user(Ok(request));
                    } else if id.starts_with("startup-group|folder|") {
                        let folder = cells.first().map(|value| value.trim()).unwrap_or("");
                        if !folder.is_empty() {
                            let request = crate::application::shell::OpenShellRequest::new(
                                crate::application::shell::ShellOpenTarget::Explorer(
                                    folder.to_owned(),
                                ),
                            )
                            .with_origin(
                                crate::application::operation::UiOrigin {
                                    page: "startup",
                                    entry: "context_menu",
                                },
                            );
                            let _ = self.execute_user(Ok(request));
                        }
                    } else if let Some(path) = cells.first().and_then(|label| {
                        crate::windows::security::startup::startup_group_registry_path(label)
                    }) {
                        self.navigate_reg_path(&path);
                        self.open_storage_tab(1);
                    }
                    return;
                }
                "属性" => {
                    let raw = cells.get(2).map(|value| value.trim()).unwrap_or("");
                    let target = crate::windows::security::startup::executable_target(raw);
                    let path = if target.is_empty() {
                        raw
                    } else {
                        target.as_str()
                    };
                    self.ctx_show_file_properties(path);
                    return;
                }
                "定位到资源管理器" => {
                    if let Some(path) = cells.get(2).filter(|value| !value.trim().is_empty()) {
                        let target = if PathBuf::from(path).is_file() {
                            crate::application::shell::ShellOpenTarget::Explorer(path.to_owned())
                        } else {
                            crate::application::shell::ShellOpenTarget::Folder(path.to_owned())
                        };
                        let request = crate::application::shell::OpenShellRequest::new(target)
                            .with_origin(crate::application::operation::UiOrigin {
                                page: "startup",
                                entry: "context_menu",
                            });
                        let _ = self.execute_user(Ok(request));
                    }
                    return;
                }
                "扫描文件" => {
                    let path = cells.get(2).map(|value| value.trim()).unwrap_or("");
                    let file = crate::windows::command_line_executable(path);
                    let file = if file.is_empty() {
                        path.to_owned()
                    } else {
                        file
                    };
                    self.ctx_scan_file(&file);
                    return;
                }
                "定位到文件管理" => {
                    let path = cells.get(2).map(|value| value.trim()).unwrap_or_default();
                    let target = crate::windows::resolve_executable_path(path);
                    let target = if target.is_empty() {
                        path.to_owned()
                    } else {
                        target
                    };
                    self.locate_in_file_manager(&target);
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "k_hijack" {
            let id = row_key.unwrap_or("");
            let raw_path = cells.get(2).map(|value| value.trim()).unwrap_or("");
            let exe_path = crate::windows::security::startup::executable_target(raw_path);
            let path = if exe_path.is_empty() {
                raw_path
            } else {
                exe_path.as_str()
            };
            match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    return;
                }
                "删除劫持项" => {
                    if id.starts_with("hijack|") {
                        self.show_confirm_dialog(
                            ui,
                            t!("delete").to_string(),
                            t!("delete").to_string(),
                            crate::app::PendingDialogAction::DeleteHijackItem { id: id.to_owned() },
                        );
                    }
                    return;
                }
                "转到劫持项" => {
                    if let Some(path) = crate::windows::security::startup::hijack_registry_path(id)
                    {
                        self.navigate_reg_path(&path);
                        self.open_storage_tab(1);
                    } else if id.starts_with("hijack-group|")
                        && let Some(path) = cells.first().and_then(|label| {
                            crate::windows::security::startup::startup_group_registry_path(label)
                        })
                    {
                        self.navigate_reg_path(&path);
                        self.open_storage_tab(1);
                    }
                    return;
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(path);
                    return;
                }
                "扫描文件" => {
                    self.ctx_scan_file(path);
                    return;
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(path);
                    return;
                }
                "属性" => {
                    self.ctx_show_file_properties(path);
                    return;
                }
                _ => {}
            }
        }
        if label == "复制单格" {
            let value = cells
                .get(hovered_col)
                .or_else(|| cells.first())
                .cloned()
                .unwrap_or_default();
            ui.copy_text(value);
            self.notify_toast(Some(ToastMessage::info(t!("cell_copied").to_string())));
            return;
        }
        if matches!(
            menu_key,
            "k_fstree" | "k_fsfiles" | "k_regtree" | "k_regvalues" | "k_unlock" | "k_pending"
        ) && self.handle_storage_ctx(ui, menu_key, label, row_key, cells)
        {
            return;
        }
        if menu_key == "p_memscan" && self.handle_prop_memscan_ctx(ui, host, label, row_key, cells)
        {
            return;
        }
        if menu_key == "p_peb" && self.handle_prop_peb_ctx(ui, host, label, row_key, cells) {
            return;
        }
        if menu_key == "p_kcb" && self.handle_prop_kcb_ctx(ui, host, label, row_key) {
            return;
        }
        if menu_key == "p_env" && self.handle_prop_env_ctx(ui, host, label, row_key) {
            return;
        }
        if menu_key == "p_window" && self.handle_prop_window_ctx(ui, host, label, row_key) {
            return;
        }
        if menu_key == "p_network" && self.handle_prop_network_ctx(ui, host, label, row_key) {
            return;
        }
        if menu_key == "p_memory" && self.handle_prop_memory_ctx(ui, host, label, row_key) {
            return;
        }
        if menu_key == "p_handle" && self.handle_prop_handle_ctx(ui, host, label, row_key, cells) {
            return;
        }
        if menu_key == "p_thread" && self.handle_thread_ctx(ui, host, label, cells) {
            return;
        }
        if matches!(menu_key, "mod_search" | "mod_search_module") {
            match label {
                "刷新" => {
                    self.pending_mod_search_refresh = true;
                    return;
                }
                "关闭句柄" => {
                    let pid = cells
                        .first()
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(0);
                    let handle = cells
                        .get(4)
                        .and_then(|value| parse_hex_address(value))
                        .unwrap_or(0);
                    let request = crate::application::handle::CloseHandleRequest::new(pid, handle)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "search",
                            entry: "context_menu",
                        });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::info!("Closed searched handle");
                        self.remove_mod_search_row(cells);
                        self.notify_toast(Some(ToastMessage::info(t!("handle_closed").to_string())));
                    }
                    return;
                }
                "卸载模块" => {
                    let pid = cells
                        .first()
                        .and_then(|v| v.parse::<u32>().ok())
                        .unwrap_or(0);
                    let base = cells
                        .get(4)
                        .and_then(|value| parse_hex_address(value))
                        .unwrap_or(0);
                    let name = cells.get(3).cloned().unwrap_or_default();
                    let request = crate::application::process::ModuleUnloadRequest::new(pid, base)
                        .with_origin(crate::application::operation::UiOrigin {
                            page: "module",
                            entry: "context_menu",
                        });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        log::info!("Unloaded searched module");
                        self.remove_mod_search_row(cells);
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
                    return;
                }
                _ => {}
            }
        }
        if menu_key == "p_module" && self.handle_module_ctx(ui, host, label, cells) {
            return;
        }
        if menu_key == "etw_detail"
            && host.starts_with("etw-event-detail-")
            && self.handle_etw_detail_ctx(ui, host, label, cells, hovered_col)
        {
            return;
        }
        if menu_key == "thread_stack"
            && host.starts_with("etw-event-detail-")
            && host.ends_with("-stack")
            && self.handle_etw_stack_ctx(ui, host, label, cells, hovered_col)
        {
            return;
        }
        if matches!(menu_key, "thread_basic" | "thread_teb" | "thread_stack")
            && self.handle_thread_info_ctx(ui, host, label, cells)
        {
            return;
        }
        if host == "table-resources" {
            match label {
                "预览资源" => return,
                "删除资源" => {
                    if !self.ui_guard(
                        label,
                        if self.scan_res_key.is_some() {
                            Ok(())
                        } else {
                            Err(crate::application::error::ValidationError::message(
                                "未选中资源",
                            ))
                        },
                    ) {
                        return;
                    }
                    self.delete_selected_resource(ui);
                    return;
                }
                "修改PE图标" => {
                    if !self.ui_guard(
                        label,
                        if self.scan_mem_target().is_some() {
                            Err(crate::application::error::ValidationError::message(
                                "内存映像不支持修改 PE 图标",
                            ))
                        } else {
                            Ok(())
                        },
                    ) {
                        return;
                    }
                    let title = tr("修改 PE 图标...").into_owned();
                    ui.show_file_dialog(
                        "scan-res-icon",
                        FileDialog::open_file().title(title).filter("ICO", &["ico"]),
                    );
                    return;
                }
                "导出资源" => {
                    if !self.ui_guard(
                        label,
                        if self.scan_res_bytes.is_empty() {
                            Err(crate::application::error::ValidationError::message(
                                "未选中可导出的资源数据",
                            ))
                        } else {
                            Ok(())
                        },
                    ) {
                        return;
                    }
                    let name = self
                        .scan_res_rva
                        .map(|rva| format!("resource_{rva:X}.bin"))
                        .unwrap_or_else(|| "resource.bin".into());
                    self.start_resource_export(ui, self.scan_res_bytes.clone(), name, "BIN", "bin");
                    return;
                }
                "导出PE图标" => {
                    if !self.ui_guard(
                        label,
                        if self.scan_res_ico_bytes.is_some() {
                            Ok(())
                        } else {
                            Err(crate::application::error::ValidationError::message(
                                "当前资源不包含可导出的图标",
                            ))
                        },
                    ) {
                        return;
                    }
                    let bytes = self.scan_res_ico_bytes.clone().unwrap_or_default();
                    self.start_resource_export(ui, bytes, "icon.ico".into(), "ICO", "ico");
                    return;
                }
                _ => {}
            }
        }
        if self.handle_log_ctx(ui, host, menu_key, label, row_key, cells) {
            return;
        }
        if self.handle_static_table_ctx(ui, host, label, cells, hovered_col) {
            return;
        }
        if label == "Demangle" && self.handle_demangle_ctx(host) {
            return;
        }
        let first = cells.first().cloned().unwrap_or_default();
        if label == "不显示系统模块" {
            let entry = self
                .table_hide_system_modules
                .entry(menu_key.to_owned())
                .or_insert(false);
            *entry = !*entry;
            let hidden = *entry;
            self.save_config();
            self.notify_toast(Some(ToastMessage::info(
                t!(if hidden {
                    "system_modules_hidden"
                } else {
                    "system_modules_shown"
                })
                .to_string(),
            )));
        } else if label == "刷新" {
            if let Some(pid) = prop_pid(host) {
                if let Some(tab) = prop_host_tab(host) {
                    self.refresh_process_tab(pid, tab);
                } else {
                    self.refresh_process_details(pid);
                }
            } else if let Some(pid) = thread_pid(host) {
                self.refresh_process_scope(
                    pid,
                    crate::domain::process_details::ProcessDetailsScope::THREADS,
                );
            }
        } else if matches!(label, "启用权限" | "禁用权限" | "移除权限") {
            let prop_host = prop_pid(host).is_some();
            let pid = prop_pid(host).or_else(|| self.context_pid(host, cells, menu_key));
            let Some(pid) = pid else {
                let _ = self.ui_guard(
                    label,
                    Err(crate::application::error::ValidationError::InvalidPid),
                );
                return;
            };
            if first.is_empty() {
                log::warn!("Select a privilege first");
                self.notify_toast(Some(ToastMessage::warn(t!("select_privilege_first").to_string())));
            } else {
                let (action, key) = match label {
                    "启用权限" => (
                        crate::windows::process::process_details::PrivilegeAction::Enable,
                        "privilege_enabled",
                    ),
                    "禁用权限" => (
                        crate::windows::process::process_details::PrivilegeAction::Disable,
                        "privilege_disabled",
                    ),
                    _ => (
                        crate::windows::process::process_details::PrivilegeAction::Remove,
                        "privilege_removed",
                    ),
                };
                let request = crate::application::process::ProcessPrivilegeRequest::new(
                    pid,
                    first.clone(),
                    action,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process",
                    entry: "privilege_menu",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    if prop_host {
                        self.refresh_process_tab(pid, 7);
                    }
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {first}",
                        t!(key).to_string()
                    ))));
                }
            }
        } else if label == "复制单格" {
            ui.copy_text(first.clone());
            self.notify_toast(Some(ToastMessage::info(t!("cell_copied").to_string())));
        } else if label == "复制选中行" {
            let visible = visible_column_sources(self, &table_layout_key(host), cells.len());
            let text = visible
                .iter()
                .filter_map(|&source| cells.get(source))
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\t");
            ui.copy_text(text);
            self.notify_toast(Some(ToastMessage::info(t!("selected_row_copied").to_string())));
        } else if label == "复制全部数据" {
            let visible = visible_column_sources(self, &table_layout_key(host), cells.len());
            let text = visible
                .iter()
                .filter_map(|&source| cells.get(source))
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join("\t");
            ui.copy_text(text);
            self.notify_toast(Some(ToastMessage::info(t!("current_row_copied").to_string())));
        } else if label.starts_with("导出") {
            let format = match label {
                "导出json" => "json",
                "导出txt" => "txt",
                "导出html" => "html",
                _ => {
                    log::warn!("Unsupported export action: {label}");
                    self.notify_toast(Some(ToastMessage::warn(format!(
                        "{}: {}",
                        tr(label),
                        t!("unknown_menu_action")
                    ))));
                    return;
                }
            };
            let Some((headers, rows)) = self.static_table_export_data(host) else {
                log::warn!("Export data unavailable for table host {host}");
                self.notify_toast(Some(ToastMessage::warn(format!(
                    "{}: {}",
                    t!("export_failed"),
                    tr(label)
                ))));
                return;
            };
            let stem = if host == "win-modsearch" {
                "modSearch"
            } else {
                host.strip_prefix("table-").unwrap_or(host)
            };
            let title = t!("export_table").to_string();
            self.export_table_rows(ui, format, headers, rows, stem, &title);
        } else if label == "查看详情" && menu_key.starts_with("log_") {
            self.handle_table_activate(ui, host, menu_key, row_key, cells);
        } else if label == "转到进程" {
            if let Ok(pid) = first.parse::<u32>() {
                let name = cells.get(1).cloned().unwrap_or_default();
                self.open_properties(ui, pid, &name, 0);
            } else if let Some((pid, name)) = self.proc_selected_info.clone() {
                self.open_properties(ui, pid, &name, 0);
            } else {
                self.navigate_to_page(0);
                self.notify_toast(Some(ToastMessage::info(
                    t!("switched_to_process_page").to_string(),
                )));
            }
        } else if label == "属性" {
            let path = cells.iter().map(|value| value.trim()).find(|value| {
                !value.is_empty()
                    && *value != "-"
                    && (value.contains(":\\") || value.starts_with("\\\\"))
            });
            self.ctx_show_file_properties(path.unwrap_or(""));
        } else if label == "关闭句柄" {
            let pid = self
                .context_pid(host, cells, menu_key)
                .or_else(|| cells.first().and_then(|value| parse_pid_cell(value)));
            let handle = cells
                .get(4)
                .and_then(|value| parse_hex_address(value))
                .filter(|value| *value != 0);
            if let (Some(pid), Some(handle)) = (pid, handle) {
                let request = crate::application::handle::CloseHandleRequest::new(pid, handle)
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "context_menu",
                        entry: "close_handle",
                    });
                if self.execute_user(Ok(request)).completed().is_some() {
                    log::info!("Closed handle");
                    self.notify_toast(Some(ToastMessage::info(t!("handle_closed").to_string())));
                }
            } else {
                log::warn!("Close handle: current row has no PID or handle value");
                self.notify_toast(Some(ToastMessage::warn(t!("handle_value").to_string())));
            }
        } else if label == "卸载模块" {
            let pid = self
                .context_pid(host, cells, menu_key)
                .or_else(|| cells.first().and_then(|value| parse_pid_cell(value)));
            let base = cells
                .get(4)
                .and_then(|value| parse_hex_address(value))
                .filter(|value| *value != 0);
            let check = match (pid, base) {
                (Some(_), Some(_)) => Ok(()),
                _ => Err(crate::application::error::ValidationError::message(
                    "缺少 PID 或模块基址",
                )),
            };
            if !self.ui_guard(label, check) {
                return;
            }
            let (Some(pid), Some(base)) = (pid, base) else {
                return;
            };
            let name = cells.get(3).cloned().unwrap_or_default();
            let request = crate::application::process::ModuleUnloadRequest::new(pid, base)
                .with_origin(crate::application::operation::UiOrigin {
                    page: "module",
                    entry: "context_menu",
                });
            if self.execute_user(Ok(request)).completed().is_some() {
                log::info!("Unloaded module");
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
        } else if label == "定位到资源管理器" {
            let path = cells
                .iter()
                .map(|value| value.trim())
                .find(|value| {
                    !value.is_empty()
                        && *value != "-"
                        && (value.contains(":\\") || value.starts_with("\\\\"))
                })
                .unwrap_or_default()
                .to_owned();
            self.ctx_show_in_explorer(&path);
        } else if label == "定位到文件管理" {
            let path = cells
                .iter()
                .map(|value| value.trim())
                .find(|value| {
                    !value.is_empty()
                        && *value != "-"
                        && (value.contains(":\\") || value.starts_with("\\\\"))
                })
                .unwrap_or_default()
                .to_owned();
            self.locate_in_file_manager(&path);
        } else if label == "查看窗口信息" {
            if let Ok(pid) = first.parse::<u32>() {
                let name = cells.get(1).cloned().unwrap_or_default();
                self.open_properties(ui, pid, &name, 6);
            } else if let Some((pid, name)) = self.proc_selected_info.clone() {
                self.open_properties(ui, pid, &name, 6);
            }
        } else if label == "调用IOCTL" {
            let title = t!("ioctl_test").to_string();
            self.open_window_kind(
                ui,
                &title,
                960,
                486,
                WindowKind::IoctlTest(IoctlState::default()),
            );
        } else if label == "添加原子" {
            let title = t!("add_atom").to_string();
            self.open_page_dialog(
                ui,
                title,
                crate::ui::windows::PageDialog::AddAtom {
                    name: String::new(),
                },
            );
        } else if label == "编辑路由" {
            let mut state = EditRouteState::from_cells(cells);
            state.was_disabled = self.route_is_disabled(cells);
            let title = t!("edit_route").to_string();
            self.open_route_dialog(ui, state, &title);
        } else if label == "添加规则" || label == "编辑规则" {
            let state = EditFirewallState::from_cells(cells);
            let title = t!("edit_firewall_rule").to_string();
            self.open_firewall_dialog(ui, state, &title);
        } else if label == "查看设备列表" || label == "查看IO派遣函数" {
            let action = if label == "查看IO派遣函数" {
                KernelAction::ViewDriverIoDispatch
            } else {
                KernelAction::ViewDriverDevices
            };
            if self.ui_guard_driver_info(cells, action) {
                self.open_driver_info(ui, cells, action);
            }
        } else if label == "反汇编地址" {
            let address = cells
                .iter()
                .filter_map(|cell| parse_hex_address(cell))
                .find(|value| *value >= 0x10000)
                .or_else(|| cells.iter().find_map(|cell| parse_hex_address(cell)));
            if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                return;
            }
            let pid = self.context_pid(host, cells, menu_key);
            self.open_memrw_disasm(ui, pid, address);
        } else if label == "查看内存"
            || label == "编辑内存"
            || label == "转存到文件"
            || label == "查看对象信息"
        {
            let address = cells
                .iter()
                .filter_map(|cell| parse_hex_address(cell))
                .find(|value| *value >= 0x10000)
                .or_else(|| cells.iter().find_map(|cell| parse_hex_address(cell)));
            if label != "查看对象信息"
                && !self.ui_guard(label, require_address_value(address, "地址").map(|_| ()))
            {
                return;
            }
            let pid = self.context_pid(host, cells, menu_key);
            self.open_memrw_at(ui, pid, address);
        } else if label == "刷新DNS" {
            let request = crate::application::shell::FlushDnsRequest::new().with_origin(
                crate::application::operation::UiOrigin {
                    page: "context_menu",
                    entry: "flush_dns",
                },
            );
            if self.execute_user(Ok(request)).completed().is_some() {
                self.notify_toast(Some(ToastMessage::info(t!("dns_cache_flushed").to_string())));
            }
        } else if label == "搜索模块/句柄" {
            self.open_mod_search(ui);
        } else if label == "查看线程" {
            self.open_thread_info(ui, first.parse::<u32>().unwrap_or(6664), None);
        } else if menu_key == "headers" && label == "全部展开" {
            self.table_collapsed.remove(host);
            ui.request_repaint();
            self.notify_toast(Some(ToastMessage::info(t!("expanded_all").to_string())));
        } else if menu_key == "headers" && label == "转储PE" {
            self.start_scan_dump_pe(ui);
        } else if label == "编辑文件" {
            let position = self.resolve_scan_edit_position(Some(host), cells);
            if !self.ui_guard(
                label,
                if position.is_some() {
                    Ok(())
                } else {
                    Err(crate::application::error::ValidationError::message(
                        "缺少可编辑的地址或偏移",
                    ))
                },
            ) {
                return;
            }
            self.open_scan_editor(ui, position);
        } else {
            log::warn!("Unhandled table context action: menu={menu_key} label={label}");
            self.notify_toast(Some(ToastMessage::warn(format!(
                "{}: {}",
                tr(label),
                t!("unknown_menu_action")
            ))));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn driver_memory_range_reads_loaded_and_unloaded_driver_columns() {
        let loaded = vec![
            "0".into(),
            "sample.sys".into(),
            "0xFFFFF80012340000".into(),
            "0x10000".into(),
            r"C:\Windows\System32\drivers\sample.sys".into(),
        ];
        assert_eq!(
            driver_memory_range("k_driver", &loaded),
            Some((0xFFFF_F800_1234_0000, 0x10000))
        );

        let unloaded = vec![
            "sample.sys".into(),
            "0xFFFFF80020000000".into(),
            "0x20000".into(),
            "2026-01-01".into(),
            "Unloaded".into(),
            "2026-01-01".into(),
        ];
        assert_eq!(
            driver_memory_range("k_unloaded", &unloaded),
            Some((0xFFFF_F800_2000_0000, 0x20000))
        );
        assert_eq!(driver_memory_range("k_unloaded", &loaded), None);
    }
}
