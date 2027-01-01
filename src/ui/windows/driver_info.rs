use super::*;

pub struct DrvInfoState {
    pub tab: usize,
    pub driver_target: String,
    pub devices: Vec<Vec<String>>,
    pub dispatch: Vec<Vec<String>>,
    pub devices_version: u64,
    pub dispatch_version: u64,
    pub devices_requested: bool,
    pub dispatch_requested: bool,
}

impl DrvInfoState {
    pub fn new(driver_target: String, tab: usize) -> Self {
        Self {
            tab: tab.min(1),
            driver_target,
            devices: Vec::new(),
            dispatch: Vec::new(),
            devices_version: 0,
            dispatch_version: 0,
            devices_requested: false,
            dispatch_requested: false,
        }
    }
}

pub struct MinifilterOpsState {
    pub filter_name: String,
    pub filter_object: String,
    pub rows: Vec<Vec<String>>,
    pub rows_version: u64,
    pub requested: bool,
}

impl MinifilterOpsState {
    pub fn from_cells(cells: &[String]) -> Self {
        let cell = |index: usize| cells.get(index).map(|value| value.trim()).unwrap_or("");
        let object = cell(5);
        Self {
            filter_name: cell(0).to_owned(),
            filter_object: if object == "-" {
                String::new()
            } else {
                object.to_owned()
            },
            rows: Vec::new(),
            rows_version: 0,
            requested: false,
        }
    }
}

pub struct NdisPropertiesState {
    pub block_type: String,
    pub block_address: String,
    pub next_block: String,
    pub related_block_object: String,
    pub driver_path: String,
    pub status: String,
    pub interface_index: String,
    pub name: String,
    pub fields: Vec<(String, String)>,
    pub requested: bool,
    pub loaded: bool,
    pub error: String,
}

impl NdisPropertiesState {
    pub fn base_fields(&self) -> Vec<(String, String)> {
        vec![
            ("类型".to_owned(), self.block_type.clone()),
            ("Block 地址".to_owned(), self.block_address.clone()),
            ("下一个 Block".to_owned(), self.next_block.clone()),
            (
                "关联 Block/对象".to_owned(),
                self.related_block_object.clone(),
            ),
            ("驱动路径".to_owned(), self.driver_path.clone()),
            ("状态".to_owned(), self.status.clone()),
            ("接口索引".to_owned(), self.interface_index.clone()),
            ("名称".to_owned(), self.name.clone()),
        ]
    }

    pub fn from_cells(cells: &[String]) -> Self {
        let fields = crate::app::kernel_adapter::ndis_properties_fields(cells);
        Self {
            block_type: fields.block_type,
            block_address: fields.block_address,
            next_block: fields.next_block,
            related_block_object: fields.related_block_object,
            driver_path: fields.driver_path,
            status: fields.status,
            interface_index: fields.interface_index,
            name: fields.name,
            fields: Vec::new(),
            requested: false,
            loaded: false,
            error: String::new(),
        }
    }
}

impl App {
    pub(super) fn driver_info_target(cells: &[String]) -> (String, String) {
        let cell = |index: usize| cells.get(index).map(|value| value.trim()).unwrap_or("");
        let path = cell(4);
        let driver_name = cell(1).to_owned();
        let driver_target = if !path.is_empty() && path != "-" {
            path.to_owned()
        } else {
            driver_name.clone()
        };
        (driver_target, driver_name)
    }

    pub(crate) fn ui_guard_driver_info(
        &mut self,
        cells: &[String],
        action: crate::windows::kernel::driver_control::KernelAction,
    ) -> bool {
        let (driver_target, _) = Self::driver_info_target(cells);
        self.ui_guard(
            action.label(),
            if driver_target.is_empty() || driver_target == "-" {
                Err(crate::application::error::ValidationError::message(
                    "缺少驱动路径或名称",
                ))
            } else {
                Ok(())
            },
        )
    }

    pub(crate) fn ui_guard_driver_info_target(
        &mut self,
        target: &str,
        action: crate::windows::kernel::driver_control::KernelAction,
    ) -> bool {
        self.ui_guard(
            action.label(),
            if target.trim().is_empty() || target.trim() == "-" {
                Err(crate::application::error::ValidationError::message(
                    "缺少驱动路径或对象",
                ))
            } else {
                Ok(())
            },
        )
    }

    pub fn open_driver_info(
        &mut self,
        ui: &mut Ui<'_>,
        cells: &[String],
        action: crate::windows::kernel::driver_control::KernelAction,
    ) {
        let (driver_target, driver_name) = Self::driver_info_target(cells);
        self.open_driver_info_target(ui, driver_target, driver_name, action);
    }

    pub(crate) fn open_driver_info_target(
        &mut self,
        ui: &mut Ui<'_>,
        driver_target: String,
        driver_name: String,
        action: crate::windows::kernel::driver_control::KernelAction,
    ) {
        use crate::windows::kernel::driver_control::KernelAction;
        let tab = usize::from(matches!(action, KernelAction::ViewDriverIoDispatch));
        let base_title = t!("driver_information").to_string();
        let title = if driver_name.is_empty() {
            base_title
        } else {
            format!("{base_title} - {driver_name}")
        };
        self.open_window_kind(
            ui,
            &title,
            620.0,
            420.0,
            WindowKind::DrvInfo(DrvInfoState::new(driver_target, tab)),
        );
    }

    pub(crate) fn open_minifilter_ops(&mut self, ui: &mut Ui<'_>, cells: &[String]) {
        let state = MinifilterOpsState::from_cells(cells);
        if state.filter_name.is_empty() && state.filter_object.is_empty() {
            self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
            return;
        }
        let base_title = t!("minifilter_operations").to_string();
        let label = if state.filter_name.is_empty() {
            state.filter_object.as_str()
        } else {
            state.filter_name.as_str()
        };
        let title = format!("{base_title} - {label}");
        self.open_window_kind(ui, &title, 920.0, 460.0, WindowKind::MinifilterOps(state));
    }

    pub(crate) fn open_ndis_properties(&mut self, ui: &mut Ui<'_>, cells: &[String]) {
        let title = t!("ndis_properties").to_string();
        self.open_window_kind(
            ui,
            &title,
            860.0,
            560.0,
            WindowKind::NdisProperties(NdisPropertiesState::from_cells(cells)),
        );
    }

    pub fn refresh_driver_info(&mut self, host: &str, dispatch_tab: bool) {
        let window_id = host
            .rsplit_once('-')
            .and_then(|(_, suffix)| suffix.parse::<u64>().ok());
        if let Some(window_id) = window_id {
            self.pending_driver_info_refresh = Some((window_id, dispatch_tab));
        }
    }

    pub fn submit_driver_dispatch_symbols(
        &mut self,
        host: &str,
        address: Option<u64>,
        driver_path: Option<&str>,
    ) {
        let window_id = host
            .rsplit_once('-')
            .and_then(|(_, suffix)| suffix.parse::<u64>().ok())
            .unwrap_or(0);
        let request = crate::application::kernel::DriverDispatchSymbolsRequest {
            window_id,
            address: address.unwrap_or(0),
            driver_path: driver_path.unwrap_or("").trim().to_owned(),
            origin: None,
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_driver_dispatch_symbols_job(
        &mut self,
        window_id: u64,
        address: u64,
        driver_path: &str,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let key = DataJobKey::DriverDispatchSymbols(window_id, address);
        if self.data_jobs.is_pending(&key) {
            self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
            return;
        }
        let driver_path = driver_path.trim().to_owned();
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let symbol_repo = self.k_sym_repo;
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                Ok(DataJobValue::DriverDispatchSymbols(
                    Self::resolve_kernel_address_symbols(
                        address,
                        &driver_path,
                        &cache_dir,
                        symbol_repo,
                    ),
                ))
            },
            false,
        );
        self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
    }

    pub(crate) fn finish_driver_dispatch_symbols(
        &mut self,
        window_id: u64,
        address: u64,
        result: crate::services::background::SymbolLoadResult,
    ) {
        let symbol = result
            .symbols
            .iter()
            .find(|(addr, _)| *addr == address)
            .map(|(_, name)| name.clone());
        let mut resolved = 0usize;
        if let Some(symbol) = symbol.as_ref()
            && let Some(window) = self.windows.get_mut(&window_id)
            && let WindowKind::DrvInfo(info) = &mut window.kind
        {
            for row in &mut info.dispatch {
                if row.get(1).and_then(|value| parse_hex_u64(value.trim())) == Some(address) {
                    if row.len() < 4 {
                        row.resize(4, "-".to_owned());
                    }
                    row[3] = symbol.clone();
                    resolved += 1;
                }
            }
        }
        if resolved > 0 {
            log::info!("符号加载完成");
            self.notify_toast(Some(ToastMessage::info(
                t!("memrw_symbols_loaded", count = resolved).to_string(),
            )));
        } else {
            let error = result
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| "未找到符号".to_owned());
            log::error!("加载符号失败：{error}");
            self.notify_toast(Some(ToastMessage::error(
                t!("memrw_symbols_failed", error = error.as_str()).to_string(),
            )));
        }
    }

    pub fn submit_driver_dispatch_action(&mut self, host: &str, cells: &[String], enabled: bool) {
        let window_id = host
            .rsplit_once('-')
            .and_then(|(_, suffix)| suffix.parse::<u64>().ok())
            .unwrap_or(0);
        let function_code = cells
            .get(crate::domain::kernel_columns::net_dispatch::FUNCTION_CODE)
            .map(|value| value.trim())
            .unwrap_or("")
            .to_owned();
        let driver = cells
            .get(crate::domain::kernel_columns::net_dispatch::DRIVER_PATH)
            .map(|value| value.trim())
            .unwrap_or("")
            .to_owned();
        let request = crate::application::kernel::DriverDispatchActionRequest {
            window_id,
            function_code,
            driver,
            enabled,
            origin: None,
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_driver_dispatch_action_job(
        &mut self,
        window_id: u64,
        function_code: String,
        driver: String,
        enabled: bool,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let label = if enabled {
            "启用派遣函数"
        } else {
            "禁用派遣函数"
        };
        self.submit_data_job(
            DataJobKey::DriverDispatch(window_id, enabled),
            move || {
                crate::application::kernel::actions::driver_dispatch_enabled(
                    &driver,
                    &function_code,
                    enabled,
                )
                .map(|()| {
                    DataJobValue::DriverActionDone(format!("{label}: {driver} / {function_code}"))
                })
            },
            false,
        );
    }

    pub(super) fn submit_ndis_properties_job(
        &mut self,
        window_id: u64,
        state: &NdisPropertiesState,
    ) {
        let request = crate::application::kernel::NdisPropertiesRequest {
            window_id,
            block_type: state.block_type.trim().to_owned(),
            block_address: state.block_address.trim().to_owned(),
            next_block: state.next_block.trim().to_owned(),
            related: state.related_block_object.trim().to_owned(),
            driver_path: state.driver_path.trim().to_owned(),
            status: state.status.clone(),
            interface_index: state.interface_index.clone(),
            name: state.name.trim().to_owned(),
            origin: None,
        };
        let _ = self.execute_passive(
            Ok(request),
            crate::application::operation::PassiveOrigin::AutoRefresh {
                scope: "ndis_properties".to_owned(),
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit_ndis_properties_job_fields(
        &mut self,
        window_id: u64,
        block_type: &str,
        block_address: &str,
        next_block: &str,
        related: &str,
        driver_path: &str,
        status: &str,
        interface_index: &str,
        name: &str,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let fields = crate::application::kernel::commands::NdisPropertiesFields {
            block_type: block_type.to_owned(),
            block_address: block_address.to_owned(),
            next_block: next_block.to_owned(),
            related_block_object: related.to_owned(),
            driver_path: driver_path.to_owned(),
            status: status.to_owned(),
            interface_index: interface_index.to_owned(),
            name: name.to_owned(),
        };
        self.submit_data_job(
            DataJobKey::NdisProperties(window_id),
            move || {
                crate::application::kernel::actions::ndis_properties(&fields)
                    .map(DataJobValue::NdisProperties)
            },
            true,
        );
    }

    pub(super) fn submit_driver_info_job(&mut self, window_id: u64, driver: String, tab: usize) {
        let request = crate::application::kernel::DriverInfoRequest {
            window_id,
            driver,
            tab,
            origin: None,
        };
        let _ = self.execute_passive(
            Ok(request),
            crate::application::operation::PassiveOrigin::AutoRefresh {
                scope: "driver_info".to_owned(),
            },
        );
    }

    pub(crate) fn submit_driver_info_job_fields(
        &mut self,
        window_id: u64,
        driver: String,
        tab: usize,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let key = if tab == 0 {
            DataJobKey::DriverDevices(window_id)
        } else {
            DataJobKey::DriverIoDispatch(window_id)
        };
        self.submit_data_job(
            key,
            move || {
                let result = if tab == 0 {
                    crate::application::kernel::actions::driver_devices(&driver)
                } else {
                    crate::application::kernel::actions::driver_io_dispatch(&driver)
                };
                result.map(DataJobValue::DriverInfoRows)
            },
            false,
        );
    }

    pub(super) fn submit_minifilter_ops_job(
        &mut self,
        window_id: u64,
        filter_name: String,
        filter_object: String,
    ) {
        let request = crate::application::kernel::MinifilterOpsRequest::new(
            window_id,
            filter_name,
            filter_object,
        )
        .with_origin(crate::application::operation::UiOrigin {
            page: "kernel",
            entry: "minifilter_ops",
        });
        let _ = self.execute_passive(
            Ok(request),
            crate::application::operation::PassiveOrigin::AutoRefresh {
                scope: "minifilter_ops".to_owned(),
            },
        );
    }

    pub(crate) fn submit_minifilter_ops_job_fields(
        &mut self,
        window_id: u64,
        filter_name: String,
        filter_object: String,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        self.submit_data_job(
            DataJobKey::MinifilterOps(window_id),
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                let rows = crate::application::kernel::actions::kernel_table_rows(
                    crate::windows::kernel::driver_control::KernelTable::MinifilterOperations,
                )?;
                Ok(DataJobValue::MinifilterOpsRows(
                    crate::application::kernel::actions::filter_minifilter_operation_rows(
                        rows,
                        &filter_name,
                        &filter_object,
                    ),
                ))
            },
            false,
        );
    }

    pub(crate) fn finish_minifilter_ops_job(
        &mut self,
        window_id: u64,
        result: Result<Vec<Vec<String>>, crate::application::error::AppError>,
    ) {
        match result {
            Ok(rows) => {
                if let Some(WindowState {
                    kind: WindowKind::MinifilterOps(state),
                    ..
                }) = self.windows.get_mut(&window_id)
                {
                    state.rows = rows;
                    state.rows_version = state.rows_version.wrapping_add(1);
                }
            }
            Err(error) => {
                log::warn!("Minifilter operations query failed: {error}");
            }
        }
    }

    pub(super) fn minifilter_ops_window(
        &mut self,
        ui: &mut Ui<'_>,
        window_id: u64,
        state: &mut MinifilterOpsState,
    ) {
        if !state.requested {
            state.requested = true;
            self.admin_hint.reset_latch();
            self.submit_minifilter_ops_job(
                window_id,
                state.filter_name.clone(),
                state.filter_object.clone(),
            );
        }
        let Some(base) = self.data.tables.remove("minifilterOps") else {
            ui.text(format!("{}: minifilterOps", t!("missing_table")))
                .muted();
            return;
        };
        let host = format!("win-minifilter-ops-{window_id}");
        self.table_pane_dynamic(
            ui,
            &host,
            &base,
            &state.rows,
            state.rows_version,
            true,
        );
        self.data.tables.insert("minifilterOps".to_owned(), base);
    }

    pub(super) fn driver_info_window(
        &mut self,
        ui: &mut Ui<'_>,
        window_id: u64,
        state: &mut DrvInfoState,
    ) {
        let entering = !state.devices_requested && !state.dispatch_requested;
        if entering {
            self.admin_hint.reset_latch();
        }
        if self.pending_driver_info_refresh == Some((window_id, true)) {
            self.pending_driver_info_refresh = None;
            state.dispatch_requested = false;
        } else if self.pending_driver_info_refresh == Some((window_id, false)) {
            self.pending_driver_info_refresh = None;
            state.devices_requested = false;
        }
        if !state.devices_requested {
            state.devices_requested = true;
            self.submit_driver_info_job(window_id, state.driver_target.clone(), 0);
        }
        if !state.dispatch_requested {
            state.dispatch_requested = true;
            self.submit_driver_info_job(window_id, state.driver_target.clone(), 1);
        }
        let previous_tab = state.tab;
        let mut tab = state.tab;
        crate::ui::classic_tabs(
            ui,
            &mut tab,
            &[
                (0, t!("device_list").to_string()),
                (1, t!("io_dispatch").to_string()),
            ],
        );
        state.tab = tab.min(1);
        if state.tab != previous_tab {
            self.admin_hint.reset_latch();
        }
        ui.separator();
        let (host, key) = if state.tab == 0 {
            (format!("win-drvdev-{window_id}"), "drvDevices")
        } else {
            (format!("win-drvdisp-{window_id}"), "drvDispatch")
        };
        let Some(base) = self.data.tables.remove(key) else {
            ui.text(format!("{}: {key}", t!("missing_table"))).muted();
            return;
        };
        let (rows, version): (&[Vec<String>], u64) = if state.tab == 0 {
            (&state.devices, state.devices_version)
        } else {
            (&state.dispatch, state.dispatch_version)
        };
        self.table_pane_dynamic(ui, &host, &base, rows, version, false);
        self.data.tables.insert(key.to_owned(), base);
    }

    /// 进入驱动 IO 派遣表时，仅从本地 PDB 缓存弱加载地址符号，不触发下载。
    pub(crate) fn schedule_driver_dispatch_weak_symbols(&mut self, window_id: u64) {
        use crate::services::background::DataJobKey;
        let Some(window) = self.windows.get(&window_id) else {
            return;
        };
        let WindowKind::DrvInfo(info) = &window.kind else {
            return;
        };
        let entries: Vec<(u64, String)> = info
            .dispatch
            .iter()
            .filter_map(|row| {
                let address = row
                    .get(1)
                    .and_then(|value| crate::domain::common::parse_hex_u64(value.trim()))?;
                if address < 0x10000 {
                    return None;
                }
                let hint = row.get(2).cloned().unwrap_or_default();
                Some((address, hint))
            })
            .collect();
        if entries.is_empty() {
            return;
        }
        let key = DataJobKey::DriverDispatchWeakSymbols(window_id);
        if self.data_jobs.is_pending(&key) {
            return;
        }
        let request = crate::application::kernel::DriverDispatchWeakSymbolsRequest {
            window_id,
            entries,
            origin: None,
        };
        let _ = self.execute_passive(
            Ok(request),
            crate::application::operation::PassiveOrigin::AutoRefresh {
                scope: "driver_dispatch_symbols".to_owned(),
            },
        );
    }

    pub(crate) fn schedule_driver_dispatch_weak_symbols_job(
        &mut self,
        window_id: u64,
        entries: Vec<(u64, String)>,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let cache_dir = self.settings.symbol_cache_dir.clone();
        self.submit_data_job(
            DataJobKey::DriverDispatchWeakSymbols(window_id),
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                let symbols =
                    crate::services::background::resolve_cached_kernel_entries(entries, &cache_dir);
                Ok(DataJobValue::KernelTableSymbols(
                    crate::services::background::SymbolLoadResult {
                        symbols,
                        errors: Vec::new(),
                    },
                ))
            },
            false,
        );
    }

    pub(crate) fn finish_driver_info_job(
        &mut self,
        window_id: u64,
        tab: usize,
        result: Result<Vec<Vec<String>>, crate::application::error::AppError>,
    ) {
        match result {
            Ok(rows) => {
                if let Some(WindowState {
                    kind: WindowKind::DrvInfo(info),
                    ..
                }) = self.windows.get_mut(&window_id)
                {
                    if tab == 0 {
                        info.devices = rows;
                        info.devices_version = info.devices_version.wrapping_add(1);
                    } else {
                        info.dispatch = rows;
                        info.dispatch_version = info.dispatch_version.wrapping_add(1);
                    }
                }
                if tab == 1 {
                    self.schedule_driver_dispatch_weak_symbols(window_id);
                }
            }
            Err(error) => {
                let (method, label) = if tab == 0 {
                    ("get_driver_devices", t!("device_list").to_string())
                } else {
                    ("get_driver_io_dispatch", t!("io_dispatch").to_string())
                };
                log::warn!("DriverControl::{method} 失败：{error}；{label}将显示为空");
                if let Some(WindowState {
                    kind: WindowKind::DrvInfo(info),
                    ..
                }) = self.windows.get_mut(&window_id)
                {
                    if tab == 0 {
                        info.devices.clear();
                    } else {
                        info.dispatch.clear();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MinifilterActivationHarness {
        app: App,
        opened: bool,
    }

    impl cpui::App for MinifilterActivationHarness {
        fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
            if self.opened {
                return;
            }
            self.opened = true;
            let cells = vec![
                "ExampleFilter".to_owned(),
                "0xFFFFF80000001000".to_owned(),
                r"\SystemRoot\System32\drivers\example.sys".to_owned(),
                "-".to_owned(),
                "-".to_owned(),
                "0xFFFFF80000002000".to_owned(),
                "320000".to_owned(),
            ];
            self.app.handle_table_activate(
                ui,
                "table-notifyMinifilters",
                "k_minifilter",
                Some("row-key"),
                &cells,
            );
        }
    }

    #[test]
    fn activating_minifilter_row_opens_operations_window() {
        let Ok(mut target) = cpui::Offscreen::new(800.0, 600.0, 1.0) else {
            return;
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut harness = MinifilterActivationHarness {
            app: App::default(),
            opened: false,
        };
        ctx.frame(&mut target, &mut harness);
        let (title, state) = harness
            .app
            .windows
            .values()
            .find_map(|window| match &window.kind {
                WindowKind::MinifilterOps(state) => Some((window.title.clone(), state)),
                _ => None,
            })
            .expect("minifilter operations window opened");
        assert_eq!(title, format!("{} - ExampleFilter", t!("minifilter_operations")));
        assert_eq!(state.filter_name, "ExampleFilter");
        assert_eq!(state.filter_object, "0xFFFFF80000002000");
        assert!(!state.requested);
        assert!(state.rows.is_empty());
    }
}
