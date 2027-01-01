use super::*;

impl App {
    pub(crate) fn render_empty_table_menu(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        response: &Response,
    ) {
        if response.focused() && !ui.context_menu_open() && !ui.input().shortcuts.is_empty() {
            let ctx = TableMenuContext {
                menu_key,
                cells: None,
                rows_empty: true,
                empty_table: true,
            };
            let spec = self.table_menu_spec(&ctx);
            if let Some(label) = menu::dispatch_menu_shortcuts(ui, &spec) {
                self.handle_table_ctx(ui, host, menu_key, &label, None, None, 0);
                return;
            }
        }
        let label = menu::context_menu_spec_lazy(ui, response, || {
            let ctx = TableMenuContext {
                menu_key,
                cells: None,
                rows_empty: true,
                empty_table: true,
            };
            self.table_menu_spec(&ctx)
        });
        if let Some(label) = label {
            self.handle_table_ctx(ui, host, menu_key, &label, None, None, 0);
        }
    }

    /// 表格聚焦时，构造当前行上下文的有效菜单并分发给同一个右键动作入口。
    pub(crate) fn dispatch_table_menu_shortcuts(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        row_key: Option<&str>,
        cells: Option<&[String]>,
        hovered_col: usize,
        rows_empty: bool,
    ) -> bool {
        if menu_key.is_empty() || ui.context_menu_open() || ui.input().shortcuts.is_empty() {
            return false;
        }
        let ctx = TableMenuContext {
            menu_key,
            cells,
            rows_empty,
            empty_table: false,
        };
        let spec = self.table_menu_spec(&ctx);
        if let Some(label) = menu::dispatch_menu_shortcuts(ui, &spec) {
            self.handle_table_ctx(ui, host, menu_key, &label, row_key, cells, hovered_col);
            return true;
        }
        false
    }

    pub(crate) fn handle_table_activate(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        row_key: Option<&str>,
        cells: &[String],
    ) {
        if host.starts_with("row-detail-") {
            return;
        }
        if menu_key == "k_monitor" {
            if host == "table-monEtw"
                && let Some(event) = row_key
                    .and_then(|key| self.etw_event_details.get(key))
                    .cloned()
            {
                self.open_etw_event_detail(ui, &event, 0);
                return;
            }
            self.handle_table_ctx(ui, host, menu_key, "查看详情", row_key, Some(cells), 0);
            return;
        }
        if menu_key == "thread_stack"
            && host.starts_with("etw-event-detail-")
            && host.ends_with("-stack")
        {
            let base = host.strip_suffix("-stack").unwrap_or(host);
            let pid = self
                .etw_detail_events
                .get(base)
                .map(|event| event.pid)
                .unwrap_or(0);
            let address = cells
                .get(1)
                .and_then(|value| parse_hex_address(value))
                .or_else(|| {
                    cells
                        .iter()
                        .find_map(|value| first_hex_address_in_text(value))
                })
                .filter(|address| *address >= 0x10000);
            if let Some(address) = address {
                self.open_memrw_disasm(ui, (pid != 0).then_some(pid), Some(address));
            }
            return;
        }
        if menu_key == "k_service" {
            let pid = cells
                .get(5)
                .and_then(|value| value.trim().parse::<u32>().ok())
                .unwrap_or(0);
            if pid == 0 {
                log::warn!("Service has no running process");
                self.notify_toast(Some(ToastMessage::warn(t!("service_not_running").to_string())));
                return;
            }
            let name = crate::ui::windows::find_process_info(&self.processes, pid)
                .map(|(name, _)| name)
                .or_else(|| {
                    crate::windows::process::process_ops::process_path(pid)
                        .ok()
                        .and_then(|path| {
                            std::path::Path::new(&path)
                                .file_name()
                                .map(|name| name.to_string_lossy().into_owned())
                        })
                })
                .or_else(|| {
                    cells
                        .get(1)
                        .filter(|value| !value.trim().is_empty())
                        .cloned()
                })
                .unwrap_or_default();
            self.open_properties(ui, pid, &name, 0);
            return;
        }
        if menu_key == "k_port" {
            if let Some(pid) = cells
                .get(8)
                .and_then(|value| value.trim().parse::<u32>().ok())
                .filter(|pid| *pid != 0)
            {
                self.select_process_pid(pid);
            }
            return;
        }
        if menu_key == "k_defender" {
            if let Some(pid) = cells
                .get(2)
                .and_then(|value| value.trim().parse::<u32>().ok())
                .filter(|pid| *pid != 0)
            {
                let name = cells
                    .first()
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty() && *value != "-")
                    .or_else(|| cells.get(1).map(|value| value.trim()))
                    .unwrap_or("")
                    .to_owned();
                self.open_properties(ui, pid, &name, 0);
            }
            return;
        }
        if menu_key == "k_startup" {
            self.handle_table_ctx(ui, host, menu_key, "转到启动项", row_key, Some(cells), 0);
            return;
        }
        if menu_key == "k_hijack" {
            self.handle_table_ctx(ui, host, menu_key, "转到劫持项", row_key, Some(cells), 0);
            return;
        }
        if host == "collect-results" {
            self.open_collect_result_detail(ui, cells);
            return;
        }
        if menu_key == "k_minifilter" {
            self.open_minifilter_ops(ui, cells);
            return;
        }
        if matches!(
            menu_key,
            "k_callback"
                | "k_timer"
                | "k_thread"
                | "k_guihook"
                | "k_ssdt"
                | "k_idt"
                | "k_gdt"
                | "k_objinfo"
                | "k_drvdispatch"
                | "k_netdispatch"
                | "k_ndis"
                | "k_kdebugcb"
                | "k_wfpCallouts"
                | "k_minifilterOps"
        ) {
            self.handle_table_ctx(ui, host, menu_key, "反汇编地址", row_key, Some(cells), 0);
            return;
        }
        if menu_key == "k_guihandle" {
            self.handle_table_ctx(ui, host, menu_key, "查看内存", row_key, Some(cells), 0);
            return;
        }
        if menu_key == "k_addrtrans" {
            self.handle_table_ctx(ui, host, menu_key, "查看物理内存", row_key, Some(cells), 0);
            return;
        }
        if menu_key == "k_hotkey" {
            self.handle_table_ctx(ui, host, menu_key, "转到进程", row_key, Some(cells), 0);
            return;
        }
        if menu_key == "k_memlayout" {
            self.handle_table_ctx(ui, host, menu_key, "编辑内存", row_key, Some(cells), 0);
            return;
        }
        if menu_key == "k_memsearch" {
            let pid = cells
                .get(1)
                .and_then(|value| value.trim().parse::<u32>().ok());
            let address = cells.get(2).and_then(|value| parse_hex_address(value));
            if let (Some(pid), Some(address)) = (pid, address) {
                self.open_memrw_at(ui, Some(pid), Some(address));
            }
            return;
        }
        if menu_key == "tool_list" {
            self.run_tool_cells(cells, false);
            return;
        }
        if menu_key == "k_guiwindow" {
            let hwnd = cells
                .first()
                .and_then(|value| parse_hex_address(value))
                .unwrap_or(0);
            if hwnd != 0 {
                self.open_gui_window_info(ui, hwnd);
            }
            return;
        }
        if menu_key == "k_fstree" {
            if let Some(path) = row_key.filter(|key| !key.contains('\x01')) {
                let entry = self.table_collapsed.entry(host.to_owned()).or_default();
                if !entry.remove(path) {
                    entry.insert(path.to_owned());
                }
                ui.request_repaint();
            }
            return;
        }
        if menu_key == "k_fsfiles" {
            let name = cells.first().map(|value| value.trim()).unwrap_or("");
            if name.is_empty() {
                return;
            }
            let path = crate::ui::pages::storage::join_storage_path(&self.k_fs_dir, name);
            if std::path::Path::new(&path).is_dir() {
                self.navigate_fs_dir(&path, None);
            } else {
                let request = crate::application::shell::OpenShellRequest::new(
                    crate::application::shell::ShellOpenTarget::File(path.clone()),
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "storage",
                    entry: "file_menu",
                });
                if self.execute_user(Ok(request)).completed().is_some() {
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {path}", t!("open")))));
                }
            }
            return;
        }
        if menu_key == "k_objsections" {
            let params = ActionParams::new(cells);
            if !self.ui_guard("编辑内存", params.require_text(1, "内存区名").map(|_| ())) {
                return;
            }
            let path = crate::windows::system::objects::section_full_name(
                params.cell(0),
                params.cell(1),
                params.cell(3),
            );
            self.open_section_editor(ui, path);
            return;
        }
        if menu_key == "k_regtree" {
            if let Some(path) = row_key.filter(|key| *key != "/" && !key.contains('\x01')) {
                let entry = self.table_collapsed.entry(host.to_owned()).or_default();
                if !entry.remove(path) {
                    entry.insert(path.to_owned());
                }
                ui.request_repaint();
            }
            return;
        }
        if menu_key == "k_regvalues" {
            if self.k_reg_path == "/" || self.k_reg_path.trim().is_empty() {
                return;
            }
            let display = cells.first().map(String::as_str).unwrap_or("");
            let name = if display == t!("registry_default_value").to_string() {
                String::new()
            } else {
                display.to_owned()
            };
            self.open_registry_value_editor(ui, self.k_reg_path.clone(), name);
            return;
        }
        if menu_key == "p_thread" {
            if let Some(pid) = prop_pid(host) {
                let tid = cells
                    .get(1)
                    .and_then(|value| value.trim().parse::<u32>().ok());
                self.open_thread_info(ui, pid, tid);
            }
            return;
        }
        if menu_key == "p_module" {
            if let Some(pid) = prop_pid(host) {
                let base = cells.get(2).and_then(|value| parse_hex_address(value));
                self.open_memrw_at(ui, Some(pid), base);
            }
            return;
        }
        if menu_key == "p_handle" {
            self.open_handle_access_window(ui, host, row_key);
            return;
        }
        if menu_key == "p_memory" {
            if let Some(pid) = prop_pid(host)
                && let Some(record) = self.memory_record(host, row_key)
            {
                self.open_memrw_at(ui, Some(pid), Some(record.address));
            }
            return;
        }
        if menu_key == "p_window" {
            self.open_window_info(ui, host, row_key);
            return;
        }
        if menu_key == "p_env" {
            if let Some(pid) = prop_pid(host)
                && let Some((name, value)) = self.env_record(host, row_key)
            {
                self.open_env_edit_dialog(
                    ui,
                    pid,
                    Some(name.clone()),
                    name,
                    value,
                    "modify_environment_variable",
                );
            }
            return;
        }
        if menu_key == "p_kcb" {
            if let Some(pid) = prop_pid(host)
                && let Some(record) = self.kcb_record(host, row_key)
            {
                self.open_memrw_disasm(ui, Some(pid), Some(record.address));
            }
            return;
        }
        if menu_key == "p_peb" {
            if let Some(pid) = prop_pid(host) {
                let address = self.peb_address_for(host, row_key).or_else(|| {
                    cells
                        .iter()
                        .filter_map(|cell| parse_hex_address(cell))
                        .find(|value| *value >= 0x10000)
                });
                self.open_memrw_at(ui, Some(pid), address);
            }
            return;
        }
        if menu_key == "p_memscan" {
            if let Some(pid) = prop_pid(host) {
                let address = self
                    .memscan_record(host, row_key)
                    .map(|record| record.address)
                    .or_else(|| {
                        cells
                            .iter()
                            .filter_map(|cell| parse_hex_address(cell))
                            .find(|value| *value >= 0x10000)
                    });
                if address.is_some() {
                    self.open_memrw_at(ui, Some(pid), address);
                }
            }
            return;
        }
        let scanner_key = self.data.table_key_for(host).map(str::to_owned);
        let is_scanner_table = scanner_key
            .as_deref()
            .is_some_and(|key| crate::app::SCAN_TABLE_KEYS.contains(&key));
        if is_scanner_table {
            if let Some(position) = self.resolve_scan_edit_position(Some(host), cells) {
                self.open_scan_editor(ui, Some(position));
            }
            return;
        }
        if menu_key.starts_with("log_") {
            let headers: Vec<String> = self
                .data
                .tables
                .get(match menu_key {
                    "log_bsod" => "logBsod",
                    "log_system" => "logSystem",
                    "log_security" => "logSecurity",
                    _ => "logProgram",
                })
                .map(|def| def.cols.iter().map(|col| tr(&col.t).into_owned()).collect())
                .unwrap_or_default();
            let source = match menu_key {
                "log_bsod" => t!("blue_screen_log").to_string(),
                "log_system" => t!("system_log").to_string(),
                "log_security" => t!("security_log").to_string(),
                _ => t!("application_log").to_string(),
            };
            let title = crate::ui::windows::detail_window_title(&source, &headers, cells);
            if menu_key == "log_bsod" {
                let (table, detail) = crate::app::App::log_bsod_detail(&headers, cells);
                self.open_log_detail(ui, &title, table, detail);
            } else if menu_key == "log_system" || menu_key == "log_security" {
                let (table, detail) = crate::app::App::log_detail(&headers, cells);
                self.open_log_detail(ui, &title, table, detail);
            } else if menu_key == "log_program" {
                let (table, detail) = crate::app::App::log_program_detail(&headers, cells, row_key);
                self.open_log_detail(ui, &title, table, detail);
            } else {
                let table = crate::app::App::row_detail_table(&headers, cells);
                self.open_row_detail(ui, &title, table);
            }
        } else if menu_key == "mod_search" || menu_key == "mod_search_module" {
            let handle = cells.get(4).cloned().unwrap_or_default();
            let mut info = Vec::new();
            for (name, value) in [
                ("进程 ID", cells.first().cloned().unwrap_or_default()),
                ("进程", cells.get(1).cloned().unwrap_or_default()),
                ("类型", cells.get(2).cloned().unwrap_or_default()),
                ("名称", cells.get(3).cloned().unwrap_or_default()),
                ("值/基址", cells.get(4).cloned().unwrap_or_default()),
                ("详情", cells.get(5).cloned().unwrap_or_default()),
            ] {
                info.push((tr(name).into_owned(), value));
            }
            let process = cells
                .get(1)
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .unwrap_or("-");
            let pid = cells
                .first()
                .map(|value| value.trim())
                .filter(|value| !value.is_empty())
                .unwrap_or("-");
            let handle_text = handle.trim();
            let title = format!(
                "{} - {process} (PID {pid}) - {handle_text}",
                t!("handle_information")
            );
            self.open_window_kind(
                ui,
                &title,
                460,
                300,
                WindowKind::HandleInfo { handle, info },
            );
        } else if menu_key == "k_driver" {
            if self.ui_guard_driver_info(cells, KernelAction::ViewDriverDevices) {
                self.open_driver_info(ui, cells, KernelAction::ViewDriverDevices);
            }
        } else if menu_key == "k_objtypes" {
            let target = [cells.get(2), cells.get(0)]
                .into_iter()
                .flatten()
                .map(|value| value.trim())
                .find(|value| !value.is_empty() && *value != "-")
                .unwrap_or_default();
            if !target.is_empty() && self.ui_guard("查看类型方法", Ok(())) {
                self.open_object_type_methods(ui, target);
            }
        } else if menu_key == "k_route" {
            let mut state = EditRouteState::from_cells(cells);
            state.was_disabled = self.route_is_disabled(cells);
            let title = t!("edit_route").to_string();
            self.open_route_dialog(ui, state, &title);
        } else if menu_key == "k_firewall" {
            let state = EditFirewallState::from_cells(cells);
            let title = t!("edit_firewall_rule").to_string();
            self.open_firewall_dialog(ui, state, &title);
        } else {
            log::debug!("Table activation has no action: host={host} menu={menu_key}");
        }
    }

    pub(crate) fn handle_table_check_toggle(&mut self, id: &str, enabled: bool) {
        fn update_check(nodes: &mut [TreeNode], id: &str, enabled: bool) -> bool {
            for node in nodes {
                if node.id.as_deref() == Some(id) {
                    node.check = Some(enabled);
                    node.row_class = crate::windows::security::startup::startup_item_row_class(
                        &node.cells,
                        enabled,
                    );
                    return true;
                }
                if let Some(children) = node.children.as_mut()
                    && update_check(children, id, enabled)
                {
                    return true;
                }
            }
            false
        }
        if id.starts_with("startup|") {
            let origin = crate::application::operation::UiOrigin {
                page: "startup",
                entry: "toggle",
            };
            let mut toggled = None;
            if enabled {
                if let Some(pos) = self
                    .startup_disabled
                    .iter()
                    .position(|entry| entry.id == id)
                {
                    let entry = self.startup_disabled[pos].clone();
                    let request =
                        crate::application::security::RestoreStartupItemRequest::new(entry)
                            .with_origin(origin);
                    if self.execute_user(Ok(request)).completed().is_some() {
                        self.startup_disabled.remove(pos);
                        toggled = Some(true);
                    }
                } else {
                    let request =
                        crate::application::security::EnableStartupApprovedRequest::new(id)
                            .with_origin(origin);
                    if self.execute_user(Ok(request)).completed().is_some() {
                        toggled = Some(true);
                    }
                }
            } else {
                let request = crate::application::security::DisableStartupItemRequest::new(id)
                    .with_origin(origin);
                if let Some(mut entry) = self.execute_user(Ok(request)).completed() {
                    if let Some((group_id, order, prev_id, next_id, sibling_ids)) = self
                        .data
                        .tables
                        .get("startupItems")
                        .and_then(|def| def.tree_nodes.as_deref())
                        .and_then(|nodes| {
                            crate::windows::security::startup::tree_node_position_info(nodes, id)
                        })
                    {
                        entry.order = order;
                        entry.prev_id = prev_id;
                        entry.next_id = next_id;
                        self.startup_group_order.insert(group_id, sibling_ids);
                    }
                    self.startup_disabled.push(entry);
                    toggled = Some(false);
                }
            }
            if let Some(checked) = toggled {
                log::info!("Startup item toggled");
                if let Some(def) = self.data.table_mut("startupItems")
                    && let Some(nodes) = def.tree_nodes.as_mut()
                {
                    update_check(nodes, id, checked);
                }
                self.last_refreshed_kernel = None;
            }
        } else if id.starts_with("hijack|") {
            let origin = crate::application::operation::UiOrigin {
                page: "hijack",
                entry: "toggle",
            };
            let mut toggled = None;
            if enabled {
                if let Some(pos) = self.hijack_disabled.iter().position(|entry| entry.id == id) {
                    let entry = self.hijack_disabled[pos].clone();
                    let request =
                        crate::application::security::RestoreHijackItemRequest::new(entry)
                            .with_origin(origin);
                    if self.execute_user(Ok(request)).completed().is_some() {
                        self.hijack_disabled.remove(pos);
                        toggled = Some(true);
                    }
                } else {
                    self.handle_app_error(
                        crate::application::error::AppError::backend_other(
                            t!("hijack_toggle_unsupported").to_string(),
                        ),
                        crate::application::operation::Invocation::User {
                            window: self.current_filter_window,
                        },
                    );
                }
            } else {
                let request = crate::application::security::DisableHijackItemRequest::new(id)
                    .with_origin(origin);
                if let Some(mut entry) = self.execute_user(Ok(request)).completed() {
                    if let Some((order, prev_id, next_id)) = self
                        .data
                        .tables
                        .get("hijack")
                        .and_then(|def| def.tree_nodes.as_deref())
                        .and_then(|nodes| {
                            crate::windows::security::startup::tree_node_position(nodes, id)
                        })
                    {
                        entry.order = order;
                        entry.prev_id = prev_id;
                        entry.next_id = next_id;
                    }
                    self.hijack_disabled.push(entry);
                    toggled = Some(false);
                }
            }
            if let Some(checked) = toggled {
                log::info!("Hijack item toggled");
                if let Some(def) = self.data.table_mut("hijack")
                    && let Some(nodes) = def.tree_nodes.as_mut()
                {
                    update_check(nodes, id, checked);
                }
                self.last_refreshed_kernel = None;
            }
        }
    }
}
