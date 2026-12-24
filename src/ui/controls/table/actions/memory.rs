use super::super::*;

impl App {
    pub(crate) fn handle_memory_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        menu_key: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        let params = ActionParams::new(cells);
        match menu_key {
            "k_memstats" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    true
                }
                _ => false,
            },
            "k_memlayout" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    true
                }
                "在范围内搜索内存" => {
                    let start = params.optional_address(1);
                    let end = params.optional_address(2);
                    let check = require_address_value(start, "起始地址").and_then(|start| {
                        require_address_value(end, "结束地址").and_then(|end| {
                            if end >= start {
                                Ok(())
                            } else {
                                Err(crate::application::error::ValidationError::message(
                                    "结束地址小于起始地址",
                                ))
                            }
                        })
                    });
                    if !self.ui_guard(label, check.map(|_| ())) {
                        return true;
                    }
                    let start = start.unwrap_or(0);
                    let end = end.unwrap_or(0);
                    self.k_search_start = format!("0x{start:X}");
                    self.k_search_end = format!("0x{end:X}");
                    self.k_search_mode = 1;
                    self.open_kernel_pane("memory", "search");
                    true
                }
                "编辑内存" => {
                    let address = params.optional_address(1);
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "起始地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, address, 0);
                    true
                }
                "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性" => {
                    let path = cells_file_path(cells);
                    match label {
                        "扫描文件" => self.ctx_scan_file(&path),
                        "定位到文件管理" => {
                            if !self.ui_guard(
                                label,
                                if path.is_empty() {
                                    Err(crate::application::error::ValidationError::message(
                                        "缺少文件路径",
                                    ))
                                } else {
                                    Ok(())
                                },
                            ) {
                                return true;
                            }
                            self.locate_in_file_manager(&path);
                        }
                        "定位到资源管理器" => self.ctx_show_in_explorer(&path),
                        _ => self.ctx_show_file_properties(&path),
                    }
                    true
                }
                _ => false,
            },
            "k_addrtrans" => match label {
                "刷新" => {
                    self.last_refreshed_kernel = None;
                    true
                }
                "查看物理内存" => {
                    let address = params
                        .optional_address(4)
                        .or_else(|| params.optional_address(2));
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "页帧地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_physical_memory(ui, address.unwrap_or(0));
                    true
                }
                "查看虚拟内存" => {
                    let address = first_hex_address_in_text(params.cell(6))
                        .or_else(|| params.optional_address(6));
                    if !self.ui_guard(
                        label,
                        require_address_value(address, "虚拟地址").map(|_| ()),
                    ) {
                        return true;
                    }
                    self.open_kernel_memory(ui, Some(address.unwrap_or(0)), 0);
                    true
                }
                "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性" => {
                    let path = cells_file_path(cells);
                    match label {
                        "扫描文件" => self.ctx_scan_file(&path),
                        "定位到文件管理" => {
                            if !self.ui_guard(
                                label,
                                if path.is_empty() {
                                    Err(crate::application::error::ValidationError::message(
                                        "缺少文件路径",
                                    ))
                                } else {
                                    Ok(())
                                },
                            ) {
                                return true;
                            }
                            self.locate_in_file_manager(&path);
                        }
                        "定位到资源管理器" => self.ctx_show_in_explorer(&path),
                        _ => self.ctx_show_file_properties(&path),
                    }
                    true
                }
                _ => false,
            },
            "k_memsearch" => match label {
                "刷新" => {
                    if !self.k_search_query.trim().is_empty() {
                        self.start_memory_search();
                    } else {
                        self.k_search_status = t!("pause").to_string();
                    }
                    true
                }
                "查看内存" => {
                    let check = params
                        .require_pid(1, "PID")
                        .and_then(|_| params.require_address(2, "地址"))
                        .map(|_| ());
                    if !self.ui_guard(label, check) {
                        return true;
                    }
                    let pid = params.require_pid(1, "PID").ok();
                    let address = params.optional_address(2);
                    self.open_memrw_at(ui, pid, address);
                    true
                }
                "查看进程" => {
                    let pid = params.require_pid(1, "PID");
                    if !self.ui_guard(label, pid.map(|_| ())) {
                        return true;
                    }
                    self.select_process_pid(params.require_pid(1, "PID").unwrap_or(0));
                    true
                }
                "扫描文件" | "定位到文件管理" | "定位到资源管理器" | "属性" => {
                    let pid = parse_pid_cell(params.cell(1)).unwrap_or(0);
                    let mut path = if pid == 0 {
                        String::new()
                    } else {
                        crate::windows::system::gui::process_path(pid)
                    };
                    if path == "-" {
                        path.clear();
                    }
                    match label {
                        "扫描文件" => self.ctx_scan_file(&path),
                        "定位到文件管理" => {
                            if !self.ui_guard(
                                label,
                                if path.is_empty() {
                                    Err(crate::application::error::ValidationError::message(
                                        "缺少文件路径",
                                    ))
                                } else {
                                    Ok(())
                                },
                            ) {
                                return true;
                            }
                            self.locate_in_file_manager(&path);
                        }
                        "定位到资源管理器" => self.ctx_show_in_explorer(&path),
                        _ => self.ctx_show_file_properties(&path),
                    }
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }
}
