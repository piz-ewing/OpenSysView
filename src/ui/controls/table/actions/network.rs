use super::super::*;

impl App {
    pub(crate) fn handle_spi_ctx(
        &mut self,
        _ui: &mut Ui<'_>,
        label: &str,
        cells: &[String],
    ) -> bool {
        use crate::windows::network::spi::SpiAction;
        let params = ActionParams::new(cells);
        let spi_id = |text: &str| -> Option<u32> {
            let text = text.trim();
            text.parse::<u32>()
                .ok()
                .or_else(|| u32::from_str_radix(text.trim_start_matches("0x"), 16).ok())
                .or_else(|| u32::from_str_radix(text, 16).ok())
        };
        match label {
            "刷新" => {
                self.last_refreshed_kernel = None;
                true
            }
            "移除SPI" => {
                let kind = params.cell(0);
                let id_text = params.cell(1);
                let id = spi_id(id_text);
                let is_64 = kind.trim().eq_ignore_ascii_case("Protocol64");
                let check = if id.is_none() || kind.trim().is_empty() {
                    Err(crate::application::error::ValidationError::message(
                        "缺少有效的 SPI 类型或 ID",
                    ))
                } else {
                    Ok(())
                };
                if !self.ui_guard(label, check) {
                    return true;
                }
                self.submit_spi_action(SpiAction::Remove {
                    is_64,
                    id: id.unwrap_or(0),
                });
                true
            }
            "备份所有SPI" => {
                self.submit_spi_action(SpiAction::BackupAll);
                true
            }
            "恢复所有SPI" => {
                self.submit_spi_action(SpiAction::RestoreAll);
                true
            }
            "转到注册表" => {
                let kind = params.cell(0);
                let id = spi_id(&params.cell(1));
                if let Some(id) = id {
                    let is_64 = kind.trim().eq_ignore_ascii_case("Protocol64");
                    match crate::windows::network::spi::entry_registry_path(is_64, id) {
                        Ok(path) => {
                            self.navigate_reg_path(&path);
                            self.open_storage_tab(1);
                        }
                        Err(error) => {
                            log::error!("定位 SPI 注册表项失败：{error}");
                            self.handle_app_error(
                                error.into(),
                                crate::application::operation::Invocation::User {
                                    window: self.current_filter_window,
                                },
                            );
                        }
                    }
                } else if !self.ui_guard(
                    label,
                    Err(crate::application::error::ValidationError::message(
                        "缺少有效的 SPI ID",
                    )),
                ) {
                    return true;
                }
                true
            }
            "扫描文件" => {
                self.ctx_scan_file(params.cell(3));
                true
            }
            "定位到文件管理" => {
                self.locate_in_file_manager(params.cell(3));
                true
            }
            "定位到资源管理器" => {
                self.ctx_show_in_explorer(params.cell(3));
                true
            }
            "属性" => {
                self.ctx_show_file_properties(params.cell(3));
                true
            }
            _ => false,
        }
    }

    pub(crate) fn handle_ndis_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        _host: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        use crate::services::background::KernelSymbolTable;
        use crate::windows::kernel::driver_control::{KernelAction, NotifyAction};
        let params = ActionParams::new(cells);
        match label {
            "刷新" => {
                self.last_refreshed_kernel = None;
                true
            }
            "禁用 NDIS 过滤器" | "启用 NDIS 过滤器" => {
                use crate::domain::kernel_columns::ndis;
                let check = params
                    .require_text(ndis::BLOCK_TYPE, "类型")
                    .and_then(|_| params.require_text(ndis::BLOCK_ADDRESS, "Block 地址"))
                    .map(|_| ());
                if !self.ui_guard(label, check) {
                    return true;
                }
                let action = if label == "禁用 NDIS 过滤器" {
                    NotifyAction::DisableNdisFilter
                } else {
                    NotifyAction::EnableNdisFilter
                };
                self.submit_notify_action(cells, action);
                true
            }
            "查看派遣函数" => {
                let driver_path = params.cell(4).trim().to_owned();
                if !self
                    .ui_guard_driver_info_target(&driver_path, KernelAction::ViewDriverIoDispatch)
                {
                    return true;
                }
                let driver_name = std::path::Path::new(&driver_path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                self.open_driver_info_target(
                    ui,
                    driver_path,
                    driver_name,
                    KernelAction::ViewDriverIoDispatch,
                );
                true
            }
            "加载符号" => {
                let address = params.optional_address(1);
                if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                    return true;
                }
                self.submit_kernel_table_symbols(
                    KernelSymbolTable::Ndis,
                    address.unwrap_or(0),
                    params.cell(4),
                );
                true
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
                true
            }
            "扫描文件" => {
                self.ctx_scan_file(params.cell(4));
                true
            }
            "定位到文件管理" => {
                self.locate_in_file_manager(params.cell(4));
                true
            }
            "定位到资源管理器" => {
                self.ctx_show_in_explorer(params.cell(4));
                true
            }
            "属性" => {
                self.ctx_show_file_properties(params.cell(4));
                true
            }
            "NDIS 属性" | "NDIS属性" => {
                use crate::domain::kernel_columns::ndis;
                let check = params
                    .require_text(ndis::BLOCK_TYPE, "类型")
                    .and_then(|_| params.require_text(ndis::BLOCK_ADDRESS, "Block 地址"))
                    .map(|_| ());
                if !self.ui_guard(label, check) {
                    return true;
                }
                self.open_ndis_properties(ui, cells);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn handle_net_dispatch_ctx(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        label: &str,
        cells: &[String],
    ) -> bool {
        use crate::services::background::KernelSymbolTable;
        use crate::windows::kernel::driver_control::KernelTable;
        let params = ActionParams::new(cells);
        match label {
            "刷新" => {
                self.last_refreshed_kernel = None;
                true
            }
            "禁用派遣函数" | "启用派遣函数" => {
                use crate::domain::kernel_columns::net_dispatch;
                let check = params
                    .require_text(net_dispatch::FUNCTION_CODE, "FunctionCode")
                    .and_then(|_| params.require_text(net_dispatch::DRIVER_PATH, "驱动路径"))
                    .map(|_| ());
                if !self.ui_guard(label, check) {
                    return true;
                }
                self.submit_net_dispatch_action(host, cells, label == "启用派遣函数");
                true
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
                true
            }
            "加载符号" => {
                let address = params.optional_address(1);
                if !self.ui_guard(label, require_address_value(address, "地址").map(|_| ())) {
                    return true;
                }
                let table = match host {
                    "table-afd" => KernelTable::Afd,
                    "table-tdx" => KernelTable::Tdx,
                    "table-nsiproxy" => KernelTable::NsiProxy,
                    "table-tcpip" => KernelTable::Tcpip,
                    _ => return false,
                };
                self.submit_kernel_table_symbols(
                    KernelSymbolTable::NetDispatch(table),
                    address.unwrap_or(0),
                    params.cell(2),
                );
                true
            }
            "扫描文件" => {
                self.ctx_scan_file(params.cell(2));
                true
            }
            "定位到文件管理" => {
                self.locate_in_file_manager(params.cell(2));
                true
            }
            "定位到资源管理器" => {
                self.ctx_show_in_explorer(params.cell(2));
                true
            }
            "属性" => {
                self.ctx_show_file_properties(params.cell(2));
                true
            }
            _ => false,
        }
    }
}
