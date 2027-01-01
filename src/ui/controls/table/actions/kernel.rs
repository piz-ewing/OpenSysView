use super::super::*;

impl App {
    pub(crate) fn open_object_type_methods(&mut self, ui: &mut Ui<'_>, target: &str) {
        let target = target.trim();
        let title = format!("{} - {target}", t!("view_type_methods"));
        match crate::windows::kernel::driver_control::query_object_type_method_rows(target) {
            Ok(rows) => {
                let mut table = crate::domain::process_details::DetailTable::new(
                    &[
                        ("Method", 190.0),
                        ("Address", 150.0),
                        ("Driver Path", 320.0),
                        ("Company", 140.0),
                        ("Description", 220.0),
                    ],
                    &[1],
                );
                for row in rows {
                    table.push(row);
                }
                self.open_row_detail(ui, &title, table);
            }
            Err(error) => {
                log::warn!("Object type methods query failed: {error}");
                self.notify_toast(Some(ToastMessage::error(format!("{title}: {error}"))));
            }
        }
    }

    pub(crate) fn handle_object_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        menu_key: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        let params = ActionParams::new(cells);
        match menu_key {
            "k_objtypes" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "查看类型方法" => {
                    let target = [params.cell(2), params.cell(0)]
                        .into_iter()
                        .find(|value| !value.is_empty() && *value != "-")
                        .unwrap_or("");
                    let check = if target.is_empty() {
                        Err(crate::application::error::ValidationError::message(
                            "缺少对象类型名称",
                        ))
                    } else {
                        Ok(())
                    };
                    if !self.ui_guard(label, check) {
                        return true;
                    }
                    self.open_object_type_methods(ui, target);
                }
                _ => return false,
            },
            "k_objsections" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "编辑内存" | "转存到文件" => {
                    if !self.ui_guard(label, params.require_text(1, "内存区名").map(|_| ())) {
                        return true;
                    }
                    let name = params.cell(1);
                    let path = crate::windows::system::objects::section_full_name(
                        params.cell(0),
                        name,
                        params.cell(3),
                    );
                    if label == "编辑内存" {
                        self.open_section_editor(ui, path);
                    } else {
                        let size = parse_hex_address(params.cell(2)).unwrap_or(0);
                        if !self.ui_guard(
                            label,
                            if size == 0 {
                                Err(crate::application::error::ValidationError::message(
                                    "内存区大小不可用",
                                ))
                            } else {
                                Ok(())
                            },
                        ) {
                            return true;
                        }
                        self.pending_section_dump = Some((path, size));
                        let file_name = format!(
                            "{}_0_{size:X}.bin",
                            name.rsplit('\\').next().unwrap_or(name)
                        );
                        ui.show_file_dialog(
                            "section-dump",
                            FileDialog::save_file()
                                .title(t!("dump_to_file").to_string())
                                .file_name(file_name),
                        );
                    }
                }
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    pub(crate) fn handle_io_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        menu_key: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        let params = ActionParams::new(cells);
        match menu_key {
            "k_ssdt" | "k_idt" => {
                let (address_col, path_col) = if menu_key == "k_idt" { (5, 6) } else { (3, 4) };
                match label {
                    "刷新" => {
                        self.last_refreshed_kernel = None;
                    }
                    "反汇编地址" => {
                        let address = params.optional_address(address_col);
                        if !self.ui_guard(
                            label,
                            require_address_value(address, "虚拟地址").map(|_| ()),
                        ) {
                            return true;
                        }
                        self.open_kernel_memory(ui, address, 1);
                    }
                    "扫描文件" => {
                        self.ctx_scan_file(params.cell(path_col));
                    }
                    "定位到文件管理" => {
                        self.locate_in_file_manager(params.cell(path_col));
                    }
                    "定位到资源管理器" => {
                        self.ctx_show_in_explorer(params.cell(path_col));
                    }
                    "属性" => {
                        self.ctx_show_file_properties(params.cell(path_col));
                    }
                    _ => return false,
                }
            }
            "k_gdt" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "反汇编地址" => {
                    let address = params.optional_address(1);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, address, 1);
                }
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    pub(crate) fn handle_hotkey_ctx(&mut self, label: &str, cells: &[String]) -> bool {
        let params = ActionParams::new(cells);
        match label {
            "刷新" => {
                self.last_refreshed_kernel = None;
            }
            "删除热键" => {
                if !self.ui_guard(
                    label,
                    params
                        .require_text(crate::domain::kernel_columns::hotkeys::HOTKEY, "热键")
                        .map(|_| ()),
                ) {
                    return true;
                }
                self.submit_notify_action(cells, NotifyAction::RemoveHotkey);
            }
            "转到进程" => {
                if let Some(pid) = params
                    .cell(1)
                    .trim()
                    .parse::<u32>()
                    .ok()
                    && pid != 0
                {
                    self.select_process_pid(pid);
                }
            }
            "扫描文件" => {
                self.ctx_scan_file(params.cell(4));
            }
            "定位到文件管理" => {
                self.locate_in_file_manager(params.cell(4));
            }
            "定位到资源管理器" => {
                self.ctx_show_in_explorer(params.cell(4));
            }
            "属性" => {
                self.ctx_show_file_properties(params.cell(4));
            }
            _ => return false,
        }
        true
    }

    pub(crate) fn handle_gui_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        let params = ActionParams::new(cells);
        match menu_key {
            "k_guihook" => {
                use crate::domain::kernel_columns::{
                    gui_event_hooks, gui_message_hooks, gui_window_timers,
                };
                let kind = GuiHookKind::from_host(host);
                let address_col = match kind {
                    Some(GuiHookKind::Event) => gui_event_hooks::ADDRESS,
                    Some(GuiHookKind::Message) => gui_message_hooks::ADDRESS,
                    Some(GuiHookKind::WindowTimer) => gui_window_timers::ADDRESS,
                    None => 3,
                };
                match label {
                    "刷新" => {
                        self.last_refreshed_kernel = None;
                    }
                    "移除钩子" => {
                        let Some(kind) = kind else {
                            return false;
                        };
                        let check = match kind {
                            GuiHookKind::Message => params
                                .require_text(gui_message_hooks::HANDLE, "钩子句柄")
                                .and_then(|_| {
                                    params.require_text(gui_message_hooks::KIND, "钩子类型")
                                })
                                .map(|_| ()),
                            GuiHookKind::Event => params
                                .require_text(gui_event_hooks::HANDLE, "钩子句柄")
                                .and_then(|_| {
                                    params.require_text(gui_event_hooks::EVENT_MIN, "事件下限")
                                })
                                .and_then(|_| {
                                    params.require_text(gui_event_hooks::EVENT_MAX, "事件上限")
                                })
                                .map(|_| ()),
                            GuiHookKind::WindowTimer => params
                                .require_text(gui_window_timers::TIMER_OBJECT, "定时器对象")
                                .map(|_| ()),
                        };
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        self.submit_remove_gui_hook(cells, kind);
                    }
                    "仅显示全局钩子" => {
                        self.gui_global_hooks_only = !self.gui_global_hooks_only;
                        self.notify_toast(Some(ToastMessage::info(
                            t!(if self.gui_global_hooks_only {
                                "global_hooks_only_on"
                            } else {
                                "global_hooks_only_off"
                            })
                            .to_string(),
                        )));
                        ui.request_repaint();
                    }
                    "反汇编地址" => {
                        let address = params.optional_address(address_col);
                        if !self.ui_guard(
                            label,
                            require_address_value(address, "虚拟地址").map(|_| ()),
                        ) {
                            return true;
                        }
                        self.open_kernel_memory(ui, address, 1);
                    }
                    "扫描模块文件" | "扫描进程文件" | "属性" => {
                        let Some(kind) = kind else {
                            return false;
                        };
                        let (module_path, process_path) = gui_hook_paths(kind, cells);
                        match label {
                            "扫描模块文件" => self.ctx_scan_file(&module_path),
                            "扫描进程文件" => self.ctx_scan_file(&process_path),
                            _ => {
                                let path = if module_path.is_empty() || module_path == "-" {
                                    process_path
                                } else {
                                    module_path
                                };
                                self.ctx_show_file_properties(&path);
                            }
                        }
                    }
                    "复制单格" | "复制选中行" | "复制全部数据" | "导出json" | "导出txt"
                    | "导出html" => return false,
                    _ => return false,
                }
                true
            }
            "k_guiwindow" => {
                let hwnd = params.optional_address(0);
                let pid = hwnd
                    .and_then(crate::windows::system::gui::window_process_id)
                    .or_else(|| parse_pid_cell(params.cell(6)))
                    .unwrap_or(0);
                match label {
                    "刷新" => {
                        self.last_refreshed_kernel = None;
                    }
                    "显示窗口" | "隐藏窗口" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        let visible = label == "显示窗口";
                        let request = crate::application::window::WindowActionRequest::new(
                            hwnd.unwrap_or(0),
                            crate::application::window::WindowAction::Show(visible),
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "kernel_gui",
                                entry: "context_menu",
                            },
                        );
                        if self.execute_user(Ok(request)).completed().is_some() {
                            self.last_refreshed_kernel = None;
                        }
                    }
                    "关闭窗口" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        let request = crate::application::window::WindowActionRequest::new(
                            hwnd.unwrap_or(0),
                            crate::application::window::WindowAction::Close,
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "kernel_gui",
                                entry: "context_menu",
                            },
                        );
                        if self.execute_user(Ok(request)).completed().is_some() {
                            self.last_refreshed_kernel = None;
                        }
                    }
                    "闪烁窗口" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        if let Err(error) = self.flash_window_border(hwnd.unwrap_or(0)) {
                            log::error!("Failed to flash window: {error}");
                            self.notify_toast(Some(operation_error_toast(error)));
                        }
                    }
                    "最小化" | "最大化" | "还原" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        let handle = hwnd.unwrap_or(0);
                        let action = match label {
                            "最小化" => crate::application::window::WindowAction::Minimize,
                            "最大化" => crate::application::window::WindowAction::Maximize,
                            _ => crate::application::window::WindowAction::Restore,
                        };
                        let request =
                            crate::application::window::WindowActionRequest::new(handle, action)
                                .with_origin(crate::application::operation::UiOrigin {
                                    page: "kernel_gui",
                                    entry: "context_menu",
                                });
                        if self.execute_user(Ok(request)).completed().is_some() {
                            self.last_refreshed_kernel = None;
                        }
                    }
                    "窗口置顶" | "取消置顶" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        let topmost = label == "窗口置顶";
                        let request = crate::application::window::WindowActionRequest::new(
                            hwnd.unwrap_or(0),
                            crate::application::window::WindowAction::SetTopmost(topmost),
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "kernel_gui",
                                entry: "context_menu",
                            },
                        );
                        if self.execute_user(Ok(request)).completed().is_some() {
                            self.last_refreshed_kernel = None;
                        }
                    }
                    "移动到屏幕外" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        let handle = hwnd.unwrap_or(0);
                        let request = crate::application::window::WindowActionRequest::new(
                            handle,
                            crate::application::window::WindowAction::MoveOffscreen,
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "kernel_gui",
                                entry: "context_menu",
                            },
                        );
                        if let Some(crate::application::window::WindowActionOutput::Offscreen(
                            position,
                        )) = self.execute_user(Ok(request)).completed()
                        {
                            self.offscreen_windows.insert(handle, position);
                            self.last_refreshed_kernel = None;
                        }
                    }
                    "移回到屏幕内" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        let handle = hwnd.unwrap_or(0);
                        let saved = self.offscreen_windows.remove(&handle);
                        let request = crate::application::window::WindowActionRequest::new(
                            handle,
                            crate::application::window::WindowAction::MoveOnscreen(saved),
                        )
                        .with_origin(
                            crate::application::operation::UiOrigin {
                                page: "kernel_gui",
                                entry: "context_menu",
                            },
                        );
                        if self.execute_user(Ok(request)).completed().is_some() {
                            self.last_refreshed_kernel = None;
                        }
                    }
                    "查看窗口信息" => {
                        let check = require_address_value(hwnd, "窗口句柄").map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        self.open_gui_window_info(ui, hwnd.unwrap_or(0));
                    }
                    "转到进程" => {
                        let check = if pid == 0 {
                            Err(crate::application::error::ValidationError::message(
                                "缺少 PID",
                            ))
                        } else {
                            Ok(())
                        };
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        self.select_process_pid(pid);
                    }
                    "反汇编地址" => {
                        let address = params.optional_address(4);
                        let check = require_address_value(address, "WndProc 地址")
                            .and_then(|_| {
                                if pid == 0 {
                                    Err(crate::application::error::ValidationError::message(
                                        "缺少 PID",
                                    ))
                                } else {
                                    Ok(())
                                }
                            })
                            .map(|_| ());
                        if !self.ui_guard(label, check) {
                            return true;
                        }
                        self.open_memrw_disasm(ui, (pid != 0).then_some(pid), address);
                    }
                    "扫描文件" => {
                        self.ctx_scan_file(params.cell(8));
                    }
                    "定位到文件管理" => {
                        if !self.ui_guard(label, params.require_text(8, "文件路径").map(|_| ()))
                        {
                            return true;
                        }
                        self.locate_in_file_manager(params.cell(8));
                    }
                    "定位到资源管理器" => {
                        self.ctx_show_in_explorer(params.cell(8));
                    }
                    "属性" => {
                        self.ctx_show_file_properties(params.cell(8));
                    }
                    "复制单格" | "复制选中行" | "复制全部数据" | "导出json" | "导出txt"
                    | "导出html" => return false,
                    _ => return false,
                }
                true
            }
            "k_guihandle" => {
                let process_path = {
                    let pid = parse_pid_cell(params.cell(4)).unwrap_or(0);
                    if pid == 0 {
                        String::new()
                    } else {
                        crate::windows::system::gui::process_path(pid)
                    }
                };
                match label {
                    "刷新" => {
                        self.last_refreshed_kernel = None;
                    }
                    "查看内存" => {
                        let address = params.optional_address(3);
                        if !self.ui_guard(
                            label,
                            require_address_value(address, "对象地址").map(|_| ()),
                        ) {
                            return true;
                        }
                        self.open_kernel_memory(ui, address, 0);
                    }
                    "扫描文件" => {
                        self.ctx_scan_file(&process_path);
                    }
                    "定位到文件管理" => {
                        if !self.ui_guard(
                            label,
                            params
                                .require_text(4, "PID")
                                .and_then(|_| {
                                    if process_path.is_empty() {
                                        Err(crate::application::error::ValidationError::message(
                                            "缺少进程路径",
                                        ))
                                    } else {
                                        Ok(())
                                    }
                                })
                                .map(|_| ()),
                        ) {
                            return true;
                        }
                        self.locate_in_file_manager(&process_path);
                    }
                    "定位到资源管理器" => {
                        self.ctx_show_in_explorer(&process_path);
                    }
                    "属性" => {
                        let path = if process_path.is_empty() {
                            "-"
                        } else {
                            process_path.as_str()
                        };
                        self.ctx_show_file_properties(path);
                    }
                    "复制单格" | "复制选中行" | "复制全部数据" | "导出json" | "导出txt"
                    | "导出html" => return false,
                    _ => return false,
                }
                true
            }
            "k_atom" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    true
                }
                "添加原子" => {
                    let title = t!("add_atom").to_string();
                    self.open_page_dialog(
                        ui,
                        title,
                        crate::ui::windows::PageDialog::AddAtom {
                            name: String::new(),
                        },
                    );
                    true
                }
                "删除原子" => {
                    let atom_value = params
                        .optional_address(0)
                        .and_then(|value| u16::try_from(value).ok());
                    if !self.ui_guard(
                        label,
                        if atom_value.is_some() {
                            Ok(())
                        } else {
                            Err(crate::application::error::ValidationError::message(
                                "缺少原子值",
                            ))
                        },
                    ) {
                        return true;
                    }
                    let atom = atom_value.unwrap_or(0);
                    let request = crate::application::window::AtomActionRequest::new(
                        crate::application::window::AtomAction::Delete(atom),
                    )
                    .with_origin(crate::application::operation::UiOrigin {
                        page: "kernel_gui",
                        entry: "context_menu",
                    });
                    if self.execute_user(Ok(request)).completed().is_some() {
                        self.refresh_gui_atoms_now();
                        self.last_refreshed_kernel = None;
                        ui.request_repaint();
                        log::info!("Deleted atom");
                        self.notify_toast(Some(ToastMessage::info(t!("atom_deleted").to_string())));
                    }
                    true
                }
                "复制单格" | "复制选中行" | "复制全部数据" | "导出json" | "导出txt"
                | "导出html" => false,
                _ => false,
            },
            _ => false,
        }
    }

    pub(crate) fn handle_notify_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        use crate::services::background::KernelSymbolTable;
        let params = ActionParams::new(cells);
        match menu_key {
            "k_objcallback" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "移除回调" => {
                    use crate::domain::kernel_columns::object_callbacks;
                    let check = params
                        .require_text(object_callbacks::REGISTRATION, "Registration")
                        .and_then(|_| params.require_text(object_callbacks::ENTRY, "Entry"))
                        .map(|_| ());
                    if !self.ui_guard(label, check) {
                        return true;
                    }
                    self.show_confirm_dialog(
                        ui,
                        t!("remove_object_callback").to_string(),
                        t!("remove_object_callback_confirm").to_string(),
                        crate::app::PendingDialogAction::RemoveObjectCallback {
                            handle: params.cell(object_callbacks::REGISTRATION).to_owned(),
                            entry: params.cell(object_callbacks::ENTRY).to_owned(),
                        },
                    );
                }
                "禁用回调" | "启用回调" => {
                    if !self.ui_guard(
                        label,
                        params
                            .require_text(
                                crate::domain::kernel_columns::object_callbacks::ENTRY,
                                "Entry",
                            )
                            .map(|_| ()),
                    ) {
                        return true;
                    }
                    let action = if label == "禁用回调" {
                        NotifyAction::DisableObjectCallback
                    } else {
                        NotifyAction::EnableObjectCallback
                    };
                    self.submit_notify_action(cells, action);
                }
                _ => return false,
            },
            "k_callback" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "移除回调" | "禁用回调" | "启用回调" => {
                    use crate::domain::kernel_columns::notify_callbacks;
                    let check = params
                        .require_text(notify_callbacks::ENTRY, "回调入口")
                        .and_then(|_| params.require_text(notify_callbacks::KIND, "回调类型"))
                        .map(|_| ());
                    if !self.ui_guard(label, check) {
                        return true;
                    }
                    let action = match label {
                        "移除回调" => NotifyAction::RemoveCallback,
                        "禁用回调" => NotifyAction::DisableCallback,
                        _ => NotifyAction::EnableCallback,
                    };
                    self.submit_notify_action(cells, action);
                }
                "反汇编地址" => {
                    let address = params.optional_address(0);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, address, 1);
                }
                "加载符号" => {
                    let address = params.optional_address(0);
                    if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                        return true;
                    }
                    self.submit_kernel_table_symbols(
                        KernelSymbolTable::NotifyCallbacks,
                        address.unwrap_or(0),
                        params.cell(2),
                    );
                }
                "扫描文件" => {
                    self.ctx_scan_file(params.cell(2));
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(params.cell(2));
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(params.cell(2));
                }
                "属性" => {
                    self.ctx_show_file_properties(params.cell(2));
                }
                _ => return false,
            },
            "k_filter" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "删除过滤器" => {
                    if !self.ui_guard(
                        label,
                        params
                            .require_text(
                                crate::domain::kernel_columns::notify_filters::OBJECT_NAME,
                                "对象名",
                            )
                            .map(|_| ()),
                    ) {
                        return true;
                    }
                    self.submit_notify_action(cells, NotifyAction::DeleteFilter);
                }
                "查看设备列表" | "查看IO派遣函数" => {
                    let path = params.cell(2);
                    let driver_object = params.cell(3);
                    let target = if !path.is_empty() && path != "-" {
                        path.to_owned()
                    } else if !driver_object.is_empty() && driver_object != "-" {
                        driver_object.to_owned()
                    } else {
                        String::new()
                    };
                    let action = if label == "查看IO派遣函数" {
                        KernelAction::ViewDriverIoDispatch
                    } else {
                        KernelAction::ViewDriverDevices
                    };
                    if !self.ui_guard_driver_info_target(&target, action) {
                        return true;
                    }
                    self.open_driver_info_target(ui, target, params.cell(0).to_owned(), action);
                }
                "扫描文件" => {
                    self.ctx_scan_file(params.cell(2));
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(params.cell(2));
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(params.cell(2));
                }
                "属性" => {
                    self.ctx_show_file_properties(params.cell(2));
                }
                _ => return false,
            },
            "k_wfpfilters" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "删除过滤器" => {
                    let id_text = params.cell(0);
                    let filter_id =
                        parse_hex_address(id_text).or_else(|| id_text.trim().parse::<u64>().ok());
                    if !self.ui_guard(
                        label,
                        filter_id.map(|_| ()).ok_or_else(|| {
                            crate::application::error::ValidationError::message(
                                "缺少或无效的 FilterId",
                            )
                        }),
                    ) {
                        return true;
                    }
                    self.submit_wfp_filter_delete(filter_id.unwrap_or(0));
                }
                "清除全部WFP网络阻断" => {
                    self.submit_wfp_clear_blocks();
                }
                _ => return false,
            },
            "k_wfpCallouts" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "禁用Callout" | "启用Callout" | "删除Callout" => {
                    if !self.ui_guard(
                        label,
                        params
                            .require_text(
                                crate::domain::kernel_columns::wfp_callouts::CALLOUT_ID,
                                "CalloutId",
                            )
                            .map(|_| ()),
                    ) {
                        return true;
                    }
                    let action = match label {
                        "禁用Callout" => NotifyAction::DisableWfpCallout,
                        "启用Callout" => NotifyAction::EnableWfpCallout,
                        _ => NotifyAction::DeleteWfpCallout,
                    };
                    self.submit_notify_action(cells, action);
                }
                "反汇编地址" => {
                    let address = [2usize, 3, 4]
                        .iter()
                        .find_map(|index| params.optional_address(*index));
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, address, 1);
                }
                "加载符号" => {
                    let address = [2usize, 3, 4]
                        .iter()
                        .find_map(|index| params.optional_address(*index));
                    if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                        return true;
                    }
                    self.submit_kernel_table_symbols(
                        KernelSymbolTable::WfpCallouts,
                        address.unwrap_or(0),
                        params.cell(5),
                    );
                }
                "扫描文件" => {
                    self.ctx_scan_file(params.cell(5));
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(params.cell(5));
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(params.cell(5));
                }
                "属性" => {
                    self.ctx_show_file_properties(params.cell(5));
                }
                _ => return false,
            },
            "k_minifilter" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "禁用过滤器" | "启用过滤器" => {
                    if !self.ui_guard(
                        label,
                        params
                            .require_text(
                                crate::domain::kernel_columns::notify_minifilters::NAME,
                                "过滤器名称",
                            )
                            .map(|_| ()),
                    ) {
                        return true;
                    }
                    let action = if label == "禁用过滤器" {
                        NotifyAction::DisableMinifilter
                    } else {
                        NotifyAction::EnableMinifilter
                    };
                    self.submit_notify_action(cells, action);
                }
                "反汇编地址" => {
                    let address = params.optional_address(1);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, address, 1);
                }
                "扫描文件" => {
                    self.ctx_scan_file(params.cell(2));
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(params.cell(2));
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(params.cell(2));
                }
                "属性" => {
                    self.ctx_show_file_properties(params.cell(2));
                }
                _ => return false,
            },
            "k_timer" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "移除定时器" => {
                    use crate::domain::kernel_columns::notify_timers;
                    let check = params
                        .require_text(notify_timers::ENTRY, "回调入口")
                        .and_then(|_| {
                            params.require_text(notify_timers::TIMER_OBJECT, "定时器对象")
                        })
                        .map(|_| ());
                    if !self.ui_guard(label, check) {
                        return true;
                    }
                    self.submit_notify_action(cells, NotifyAction::RemoveTimer);
                }
                "反汇编地址" => {
                    let address = params.optional_address(0);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, address, 1);
                }
                "加载符号" => {
                    let address = params.optional_address(0);
                    if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                        return true;
                    }
                    self.submit_kernel_table_symbols(
                        KernelSymbolTable::NotifyTimers,
                        address.unwrap_or(0),
                        params.cell(4),
                    );
                }
                "扫描文件" => {
                    self.ctx_scan_file(params.cell(4));
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(params.cell(4));
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(params.cell(4));
                }
                "属性" => {
                    self.ctx_show_file_properties(params.cell(4));
                }
                _ => return false,
            },
            "k_thread" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                }
                "挂起线程" | "恢复线程" => {
                    let tid = params
                        .cell(1)
                        .trim()
                        .parse::<u32>()
                        .ok()
                        .filter(|value| *value != 0);
                    if !self.ui_guard(
                        label,
                        tid.map(|_| ()).ok_or_else(|| {
                            crate::application::error::ValidationError::message("缺少线程ID")
                        }),
                    ) {
                        return true;
                    }
                    let action = if label == "挂起线程" {
                        KernelAction::SuspendSystemThread
                    } else {
                        KernelAction::ResumeSystemThread
                    };
                    self.kernel_mode_action(
                        action,
                        crate::windows::kernel::driver_control::KernelActionTarget::Thread {
                            tid: tid.unwrap_or(0),
                        },
                    );
                }
                "查看基本信息" | "查看线程栈" => {
                    let tid = params
                        .cell(1)
                        .trim()
                        .parse::<u32>()
                        .ok()
                        .filter(|value| *value != 0);
                    if !self.ui_guard(
                        label,
                        tid.map(|_| ()).ok_or_else(|| {
                            crate::application::error::ValidationError::message("缺少线程ID")
                        }),
                    ) {
                        return true;
                    }
                    let tid = tid.unwrap_or(0);
                    let tab = if label == "查看基本信息" { 0 } else { 3 };
                    match crate::application::kernel::actions::thread_details(0, tid) {
                        Ok(details) => {
                            self.open_thread_info_tab(ui, details.pid, Some(tid), tab);
                        }
                        Err(error) => {
                            log::warn!("Failed to query thread details: {error}");
                            self.notify_toast(Some(ToastMessage::error(format!(
                                "{label}: {error}"
                            ))));
                        }
                    }
                }
                "反汇编地址" => {
                    let address = params.optional_address(5);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, address, 1);
                }
                "加载符号" => {
                    let address = params.optional_address(5);
                    if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                        return true;
                    }
                    let table = if host == "table-notifySysThreads" {
                        KernelSymbolTable::NotifySysThreads
                    } else {
                        KernelSymbolTable::NotifyWorkers
                    };
                    self.submit_kernel_table_symbols(table, address.unwrap_or(0), params.cell(6));
                }
                "扫描文件" => {
                    self.ctx_scan_file(params.cell(6));
                }
                "定位到文件管理" => {
                    self.locate_in_file_manager(params.cell(6));
                }
                "定位到资源管理器" => {
                    self.ctx_show_in_explorer(params.cell(6));
                }
                "属性" => {
                    self.ctx_show_file_properties(params.cell(6));
                }
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    pub(crate) fn handle_minifilter_ops_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        let Some(window_id) = host
            .strip_prefix("win-minifilter-ops-")
            .and_then(|suffix| suffix.parse::<u64>().ok())
        else {
            return false;
        };
        match label {
            "刷新" => {
                if let Some(crate::ui::windows::WindowState {
                    kind: crate::ui::windows::WindowKind::MinifilterOps(state),
                    ..
                }) = self.windows.get_mut(&window_id)
                {
                    state.requested = false;
                    ui.request_repaint();
                }
                true
            }
            "反汇编地址" => {
                let params = ActionParams::new(cells);
                let address = params
                    .optional_address(2)
                    .or_else(|| params.optional_address(3));
                if !self.ui_guard(
                    label,
                    require_address_value(address, "虚拟地址").map(|_| ()),
                ) {
                    return true;
                }
                self.open_kernel_memory(ui, address, 1);
                true
            }
            "复制全部数据" | "导出json" | "导出txt" | "导出html" => {
                let Some(rows) = self.windows.get(&window_id).and_then(|window| match &window.kind {
                    crate::ui::windows::WindowKind::MinifilterOps(state) => {
                        Some(state.rows.clone())
                    }
                    _ => None,
                }) else {
                    return false;
                };
                let headers: Vec<String> = self
                    .data
                    .tables
                    .get("minifilterOps")
                    .map(|def| def.cols.iter().map(|col| tr(&col.t).into_owned()).collect())
                    .unwrap_or_default();
                match label {
                    "复制全部数据" => self.copy_table_rows(ui, &rows),
                    _ => {
                        let format = match label {
                            "导出json" => "json",
                            "导出txt" => "txt",
                            _ => "html",
                        };
                        let title = t!("minifilter_operations").to_string();
                        self.export_table_rows(ui, format, headers, rows, "minifilterOps", &title);
                    }
                }
                true
            }
            _ => false,
        }
    }

    pub(crate) fn handle_driver_info_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        menu_key: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        if matches!(label, "复制全部数据" | "导出json" | "导出txt" | "导出html") {
            let Some(window_id) = host
                .rsplit_once('-')
                .and_then(|(_, suffix)| suffix.parse::<u64>().ok())
            else {
                return false;
            };
            let dispatch = menu_key == "k_drvdispatch";
            let expected_prefix = if dispatch {
                "win-drvdisp-"
            } else {
                "win-drvdev-"
            };
            if !host.starts_with(expected_prefix) {
                return false;
            }
            let rows = match self.windows.get(&window_id).map(|window| &window.kind) {
                Some(WindowKind::DrvInfo(info)) => {
                    if dispatch {
                        info.dispatch.clone()
                    } else {
                        info.devices.clone()
                    }
                }
                _ => return false,
            };
            let stem = if dispatch {
                "drvDispatch"
            } else {
                "drvDevices"
            };
            let headers: Vec<String> = self
                .data
                .tables
                .get(stem)
                .map(|def| def.cols.iter().map(|col| tr(&col.t).into_owned()).collect())
                .unwrap_or_default();
            match label {
                "复制全部数据" => self.copy_table_rows(ui, &rows),
                "导出json" | "导出txt" | "导出html" => {
                    let format = match label {
                        "导出json" => "json",
                        "导出txt" => "txt",
                        _ => "html",
                    };
                    let title = t!("driver_information").to_string();
                    self.export_table_rows(ui, format, headers, rows, stem, &title);
                }
                _ => unreachable!(),
            }
            return true;
        }
        let params = ActionParams::new(cells);
        match (menu_key, label) {
            ("k_drvdevices", "查看内存") => {
                let address = params.optional_address(0);
                if !self.ui_guard(
                    label,
                    require_address_value(address, "虚拟地址").map(|_| ()),
                ) {
                    return true;
                }
                self.open_kernel_memory(ui, address, 0);
                true
            }
            ("k_drvdevices", "调用IOCTL") => {
                let mut state = IoctlState::default();
                if let Some(device) = cells
                    .get(1)
                    .map(|value| value.trim())
                    .filter(|value| !value.is_empty())
                {
                    state.device = device.to_owned();
                }
                let title = t!("ioctl_test").to_string();
                self.open_window_kind(ui, &title, 960.0, 486.0, WindowKind::IoctlTest(state));
                true
            }
            ("k_drvdispatch", "禁用派遣函数" | "启用派遣函数") => {
                let check = params
                    .require_text(0, "FunctionCode")
                    .and_then(|_| params.require_text(2, "驱动路径"))
                    .map(|_| ());
                if !self.ui_guard(label, check) {
                    return true;
                }
                self.submit_driver_dispatch_action(host, cells, label == "启用派遣函数");
                true
            }
            ("k_drvdispatch", "反汇编地址") => {
                let address = params.optional_address(1);
                if !self.ui_guard(
                    label,
                    require_address_value(address, "虚拟地址").map(|_| ()),
                ) {
                    return true;
                }
                self.open_kernel_memory(ui, address, 1);
                true
            }
            ("k_drvdispatch", "加载符号") => {
                let address = params.optional_address(1);
                if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                    return true;
                }
                let driver_path = params.cell(2);
                let driver_path = (!driver_path.is_empty()).then_some(driver_path);
                self.submit_driver_dispatch_symbols(host, address, driver_path);
                true
            }
            ("k_drvdispatch", "扫描文件") => {
                self.ctx_scan_file(params.cell(2));
                true
            }
            ("k_drvdispatch", "定位到文件管理") => {
                let check = params.require_text(2, "驱动路径").map(|_| ());
                if !self.ui_guard(label, check) {
                    return true;
                }
                self.locate_in_file_manager(params.cell(2));
                true
            }
            ("k_drvdispatch", "定位到资源管理器") => {
                self.ctx_show_in_explorer(params.cell(2));
                true
            }
            _ => false,
        }
    }
}
