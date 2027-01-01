use crate::messages::tr;
use crate::ui::toast::ToastMessage;
use cpui::t;
pub mod feature_map;
pub mod process_properties;
pub mod settings;

use cpui::{
    Bitmap, Color, FileDialog, Font, IconName, Key, Length, Options, Painter, Rect, Response,
    Shortcut, Sizing, Style, TableColumn, Ui, Window,
};
use std::cell::Cell;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use self::feature_map::FeatureMapState;
use crate::app::App;
use crate::domain::common::parse_hex_u64;
use crate::services::background::{DataJobKey, MemSymbolOutcome, OneShot, OneShotPoll};
use crate::ui::controls::menu;
use crate::windows::memory::memory_backend::{
    MemReadData, MemWriteOutcome, MemoryBackend, MemoryBackendKind, MemoryMode,
    create_memory_backend,
};

mod column_chooser;
mod module_search;
mod page_dialogs;
pub(crate) use column_chooser::{ChooseColumnsState, ColumnChoice};
pub use module_search::ModSearchState;

mod handle_editor;
pub use handle_editor::{HandleAccessState, HandlePermissionsState};

mod details;
mod driver_info;
mod forms;
mod memory_rw;
mod scan;
mod tools;
mod update;
mod window_info;

pub(crate) use details::detail_window_title;
pub use details::{EtwEventDetailState, RowDetailState};
pub use driver_info::{DrvInfoState, MinifilterOpsState, NdisPropertiesState};
pub use forms::{
    DumpPeState, EditFirewallState, EditRouteState, EnvEditState, IoctlState, MemoryProtectState,
    StorageInputKind, StorageInputState,
};
pub use page_dialogs::{PageDialog, PageDialogSlot};
pub use scan::PortScanState;
pub use tools::{FilterRulesKind, FilterRulesState, LocalIpState, TrafficDetailsState};
pub use update::UpdateWindowState;
pub use window_info::WindowInfoState;

pub struct WindowState {
    pub id: u64,
    pub created_frame: u64,
    pub seen_open: bool,
    pub title: String,
    pub icon: Option<Bitmap>,
    pub resizable: bool,
    pub corners_applied: bool,
    pub kind: WindowKind,
}

pub enum WindowKind {
    RowDetail(Box<RowDetailState>),
    EtwEventDetail(Box<EtwEventDetailState>),
    HandleInfo {
        handle: String,
        info: Vec<(String, String)>,
    },
    DrvInfo(DrvInfoState),
    MinifilterOps(MinifilterOpsState),
    NdisProperties(NdisPropertiesState),
    IoctlTest(IoctlState),
    PortScan(PortScanState),
    TrafficDetails(TrafficDetailsState),
    LocalIp(LocalIpState),
    Properties {
        pid: u32,
        tab: usize,
        sec_tab: usize,
        last_refreshed_tab: Option<usize>,
    },
    ThreadInfo {
        pid: u32,
        tid: Option<u32>,
        tab: usize,
        last_refreshed_tab: Option<usize>,
    },
    MemRw(MemRwState),
    ModSearch(ModSearchState),
    WindowInfo(Box<WindowInfoState>),
    FilterRules(FilterRulesState),
    Settings,
    Console,
    FeatureMap(FeatureMapState),
    Update(UpdateWindowState),
}

impl WindowKind {
    /// Stable key used to remember and restore this window type's size.
    pub fn size_key(&self) -> &'static str {
        match self {
            WindowKind::RowDetail(_) => "row_detail",
            WindowKind::EtwEventDetail(_) => "etw_event_detail",
            WindowKind::HandleInfo { .. } => "handle_info",
            WindowKind::DrvInfo(_) => "driver_info",
            WindowKind::MinifilterOps(_) => "minifilter_ops",
            WindowKind::NdisProperties(_) => "ndis_properties",
            WindowKind::IoctlTest(_) => "ioctl_test",
            WindowKind::PortScan(_) => "port_scan",
            WindowKind::TrafficDetails(_) => "traffic_details",
            WindowKind::LocalIp(_) => "local_ip",
            WindowKind::Properties { .. } => "properties",
            WindowKind::ThreadInfo { .. } => "thread_info",
            WindowKind::MemRw(state) => {
                if state.file_mode {
                    "file_rw"
                } else {
                    "memory_rw"
                }
            }
            WindowKind::ModSearch(_) => "mod_search",
            WindowKind::WindowInfo(_) => "window_info",
            WindowKind::FilterRules(_) => "filter_rules",
            WindowKind::Settings => "settings",
            WindowKind::Console => "console",
            WindowKind::FeatureMap(_) => "feature_map",
            WindowKind::Update(_) => "update",
        }
    }
}

fn parse_ioctl_input(text: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = text
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != ',' && *ch != ';')
        .collect();
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if cleaned.len() % 2 != 0 {
        return Err("invalid hexadecimal input".into());
    }
    hex::decode(cleaned).map_err(|error| format!("invalid hexadecimal input: {error}"))
}

mod memory_editor;
pub use memory_editor::*;

fn kv_row(ui: &mut Ui<'_>, label: &str, value: &str) {
    ui.row().w_fill().gap(10).items_center().children(|ui| {
        ui.text(label).w(110);
        ui.text(value).w_fill().selectable();
    });
}

fn route_input_row(
    ui: &mut Ui<'_>,
    label: &str,
    value: &mut String,
    placeholder: &str,
    label_w: f32,
    autofocus: bool,
) -> bool {
    let mut submitted = false;
    ui.row().w_fill().gap(6).items_center().children(|ui| {
        ui.text(label).w(label_w);
        let mut input = ui.text_input(value);
        if !placeholder.is_empty() {
            input = input.placeholder(placeholder.to_owned());
        }
        if autofocus {
            input = input.autofocus();
        }
        submitted = input.small().w_fill().submitted();
    });
    submitted
}

pub fn form_row_ex(
    ui: &mut Ui<'_>,
    label: &str,
    value: &mut String,
    mono: bool,
    autofocus: bool,
) -> bool {
    let mut submitted = false;
    ui.row().w_fill().gap(8).items_center().children(|ui| {
        ui.text(label).w(96);
        let input = ui.text_input(value);
        let input = if mono { input.mono() } else { input };
        let input = if autofocus { input.autofocus() } else { input };
        submitted = input.w_fill().submitted();
    });
    submitted
}

fn parse_pid_base(text: &str, hex: bool) -> Option<u32> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if hex {
        let text = text
            .strip_prefix("0x")
            .or_else(|| text.strip_prefix("0X"))
            .unwrap_or(text);
        u32::from_str_radix(text, 16).ok()
    } else {
        text.parse().ok()
    }
}

pub(crate) fn find_process_info(
    nodes: &[crate::domain::process::ProcessNode],
    pid: u32,
) -> Option<(String, String)> {
    for node in nodes {
        if node.pid.parse::<u32>().ok() == Some(pid) {
            let mut path = node.path.clone();
            if path.trim().is_empty() || path == "-" {
                path = crate::windows::process::process_ops::process_path(pid).unwrap_or_default();
            }
            return Some((node.name.clone(), path));
        }
        if let Some(found) = find_process_info(&node.children, pid) {
            return Some(found);
        }
    }
    None
}

fn parse_address_input(text: &str) -> Option<u64> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        u64::from_str_radix(text, 16)
            .ok()
            .or_else(|| text.parse::<u64>().ok())
    }
}

impl App {
    pub fn open_window_kind(
        &mut self,
        ui: &mut Ui<'_>,
        title: &str,
        w: impl Length,
        h: impl Length,
        kind: WindowKind,
    ) {
        self.open_window_kind_with_icon(ui, title, w, h, kind, None);
    }

    pub fn open_window_kind_with_icon(
        &mut self,
        ui: &mut Ui<'_>,
        title: &str,
        w: impl Length,
        h: impl Length,
        kind: WindowKind,
        icon: Option<Bitmap>,
    ) {
        self.next_win_id += 1;
        let id = self.next_win_id;
        let titlebar_height = crate::ui::theme::spec().titlebar.height;
        let fixed_compact = matches!(kind, WindowKind::Update(_));
        let (width, height) = if fixed_compact {
            crate::windows::system::window::fit_to_work_area(w.px(), h.px() + titlebar_height)
        } else {
            match self.window_sizes.get(kind.size_key()).copied() {
                Some(saved) if saved.width >= 100.0 && saved.height >= 100.0 => {
                    crate::windows::system::window::fit_to_work_area(saved.width, saved.height)
                }
                _ => crate::windows::system::window::fit_to_work_area(
                    w.px(),
                    h.px() + titlebar_height,
                ),
            }
        };
        let position = self.allocate_child_window_position(width, height);
        let window_icon = icon.or_else(|| self.icons.app());
        let mut options = Options::new(title.to_owned())
            .size(width, height)
            .position(position.0, position.1)
            .min_size(360.0_f32.min(width), 220.0_f32.min(height))
            .decorations(false)
            .resizable(!fixed_compact);
        if let Some(icon) = window_icon.clone() {
            options = options.icon(icon);
        }
        let win = Window::named(("win", id));
        ui.open_window(win, options);
        self.last_child_window_pos = Some(position);
        self.last_child_window_id = Some(id);
        self.child_window_positions.insert(id, position);
        self.windows.insert(
            id,
            WindowState {
                id,
                created_frame: self.frame,
                seen_open: false,
                title: title.to_owned(),
                icon: window_icon,
                resizable: true,
                corners_applied: false,
                kind,
            },
        );
    }

    pub fn open_mod_search(&mut self, ui: &mut Ui<'_>) {
        let title = t!("search_modules_handles").to_string();
        for map_key in ["win-modsearch", "modSearch"] {
            self.table_filter.remove(map_key);
            self.table_filter_type.remove(map_key);
            self.table_regex.remove(map_key);
            self.table_selected.remove(map_key);
            self.table_row_selection.remove(map_key);
            self.table_cell_selection.remove(map_key);
            self.table_sort.remove(map_key);
        }
        if let Some(table) = self.data.table_mut("modSearch") {
            table.rows.clear();
        }
        self.open_window_kind(
            ui,
            &title,
            1180.0,
            660.0,
            WindowKind::ModSearch(ModSearchState::default()),
        );
    }

    /// 按内核地址（或路径提示）定位所属内核模块，并下载/解析单个地址的符号。
    pub(crate) fn resolve_kernel_address_symbols(
        address: u64,
        path_hint: &str,
        cache_dir: &str,
        symbol_repo: usize,
    ) -> crate::services::background::SymbolLoadResult {
        use crate::services::background::SymbolLoadResult;
        let path_hint = path_hint.trim();
        let path_hint = if path_hint == "-" { "" } else { path_hint };
        let modules = crate::windows::kernel::drivers::system_module_images();
        let module = modules
            .iter()
            .find(|(_, base, size, _)| {
                *size > 0 && address >= *base && address < base.saturating_add(*size as u64)
            })
            .or_else(|| {
                (!path_hint.is_empty())
                    .then(|| {
                        modules
                            .iter()
                            .find(|(_, _, _, path)| path.eq_ignore_ascii_case(path_hint))
                    })
                    .flatten()
            });
        let Some((_, module_base, module_size, module_path)) = module.cloned() else {
            return SymbolLoadResult {
                errors: vec!["未找到所属的内核模块".to_owned()],
                ..Default::default()
            };
        };
        let module_path = if module_path.trim().is_empty() {
            path_hint.to_owned()
        } else {
            module_path
        };
        match crate::windows::process::process_details::resolve_kernel_symbols_with_cache(
            &module_path,
            module_base,
            module_size as u64,
            &[address],
            cache_dir,
            symbol_repo,
        ) {
            Ok(results) => {
                let symbols: Vec<(u64, String)> = results
                    .into_iter()
                    .filter_map(|(addr, name)| name.map(|name| (addr, name)))
                    .collect();
                let errors = if symbols.is_empty() {
                    vec!["未找到符号".to_owned()]
                } else {
                    Vec::new()
                };
                SymbolLoadResult { symbols, errors }
            }
            Err(error) => SymbolLoadResult {
                errors: vec![error.to_string()],
                ..Default::default()
            },
        }
    }

    fn apply_rounded_window_corners(ui: &mut Ui<'_>) {
        use cpui::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        use windows_sys::Win32::Graphics::Dwm::{
            DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
        };
        if let Ok(handle) = ui.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            let hwnd = win32.hwnd.get() as windows_sys::Win32::Foundation::HWND;
            let preference = DWMWCP_ROUND;
            unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE as u32,
                    (&preference as *const i32).cast(),
                    std::mem::size_of_val(&preference) as u32,
                );
            }
        }
    }

    pub fn render_window(&mut self, ui: &mut Ui<'_>, state: &mut WindowState) {
        self.handle_file_dialogs(ui);
        self.note_window_position(false, state.id, ui);
        let size_key = state.resizable.then(|| state.kind.size_key());
        let compact_tool = matches!(state.kind, WindowKind::MemRw(_));
        let settings_window = matches!(state.kind, WindowKind::Settings);
        let console_window = matches!(state.kind, WindowKind::Console);
        let surface = if settings_window {
            ui.theme().background
        } else {
            ui.theme().surface
        };
        let title = state.title.clone();
        let icon = state.icon.clone();
        let resizable = state.resizable;
        let window_id = state.id;
        if !state.corners_applied {
            state.corners_applied = true;
            Self::apply_rounded_window_corners(ui);
        }
        ui.column().fill().gap(0).children(|ui| {
            self.render_window_titlebar(ui, &title, icon.as_ref(), resizable);
            ui.column()
                .w_fill()
                .h_fill()
                .bg(surface)
                .p(if console_window {
                    0
                } else if compact_tool {
                    8
                } else if settings_window {
                    14
                } else {
                    12
                })
                .gap(if console_window {
                    0
                } else if compact_tool {
                    4
                } else if settings_window {
                    10
                } else {
                    8
                })
                .children(|ui| match &mut state.kind {
                    WindowKind::Properties {
                        pid,
                        tab,
                        sec_tab,
                        last_refreshed_tab,
                        ..
                    } => self.properties_window(ui, *pid, tab, sec_tab, last_refreshed_tab),
                    WindowKind::ThreadInfo {
                        pid,
                        tid,
                        tab,
                        last_refreshed_tab,
                    } => self.thread_window(ui, *pid, *tid, tab, last_refreshed_tab),
                    WindowKind::MemRw(s) => self.memrw_window(ui, s),
                    WindowKind::ModSearch(s) => self.modsearch_window(ui, s),
                    WindowKind::WindowInfo(s) => self.window_info_window(ui, s),
                    WindowKind::RowDetail(s) => self.row_detail_window(ui, s),
                    WindowKind::HandleInfo { handle, info } => {
                        ui.text(format!("{} {handle}", t!("handle_information")))
                            .selectable()
                            .text_sm()
                            .muted();
                        for (k, v) in info.iter() {
                            kv_row(ui, k, v);
                        }
                        ui.spacer();
                        ui.row().w_fill().justify_end().children(|ui| {
                            if ui.button(t!("close")).primary().clicked() {
                                ui.close_window();
                            }
                        });
                    }
                    WindowKind::DrvInfo(info) => {
                        self.driver_info_window(ui, window_id, info);
                    }
                    WindowKind::MinifilterOps(state) => {
                        self.minifilter_ops_window(ui, window_id, state);
                    }
                    WindowKind::NdisProperties(s) => {
                        if !s.requested {
                            self.admin_hint.reset_latch();
                            s.requested = true;
                            self.submit_ndis_properties_job(window_id, s);
                        }
                        let rows: Vec<Vec<String>> = s
                            .fields
                            .iter()
                            .map(|(key, value)| vec![tr(key).into_owned(), value.clone()])
                            .collect();
                        let table = crate::domain::process_details::DetailTable {
                            columns: vec![
                                (t!("field").to_string(), 240.0),
                                (t!("value").to_string(), 580.0),
                            ],
                            rows,
                            depths: Vec::new(),
                            row_classes: Vec::new(),
                            cell_classes: Vec::new(),
                            mono_cols: vec![1],
                            row_keys: Vec::new(),
                            icon_col: None,
                            row_icons: serde_json::Value::Null,
                            striped: true,
                        };
                        let host = format!("ndisprops-{window_id}");
                        self.detail_table(ui, &host, &table, None, false);
                    }
                    WindowKind::IoctlTest(s) => {
                        let device_label = t!("device_handle").to_string();
                        let mut call = form_row_ex(ui, &device_label, &mut s.device, false, true);
                        let label = t!("ioctl_code").to_string();
                        call |= form_row_ex(ui, &label, &mut s.code, true, false);
                        let label = t!("input_data").to_string();
                        call |= form_row_ex(ui, &label, &mut s.input, true, false);
                        let label = t!("output_length").to_string();
                        call |= form_row_ex(ui, &label, &mut s.out_len, true, false);
                        ui.row().w_fill().gap(8).children(|ui| {
                            let call_button = ui.button(t!("call")).primary();
                            if call_button.clicked() {
                                call = true;
                            }
                            if ui.button(t!("cancel")).clicked() {
                                ui.close_window();
                            }
                        });
                        if call {
                            let code = parse_hex_u64(&s.code)
                                .and_then(|value| u32::try_from(value).ok())
                                .ok_or_else(|| "invalid IOCTL code".to_string());
                            let input = parse_ioctl_input(&s.input);
                            let out_len = parse_hex_u64(&s.out_len).unwrap_or(0x100) as usize;
                            match (code, input) {
                                (Ok(code), Ok(input)) => {
                                    let device = s.device.trim().to_owned();
                                    s.result.clear();
                                    s.result_ok = true;
                                    let request = crate::application::kernel::IoctlRequest::new(
                                        device, code, input, out_len,
                                    )
                                    .with_origin(crate::application::operation::UiOrigin {
                                        page: "ioctl",
                                        entry: "call",
                                    });
                                    if let Some(output) = self.execute_user(Ok(request)).completed()
                                    {
                                        let mut text = format!(
                                            "{}: {} 0x{:X}",
                                            t!("call_succeeded"),
                                            t!("bytes_returned"),
                                            output.bytes_returned
                                        );
                                        if !output.output.is_empty() {
                                            let hex_output = output
                                                .output
                                                .iter()
                                                .map(|byte| format!("{byte:02X}"))
                                                .collect::<Vec<_>>()
                                                .join(" ");
                                            text.push('\n');
                                            text.push_str(&hex_output);
                                        }
                                        s.result = text;
                                    } else {
                                        s.result_ok = false;
                                        s.result = t!("error_operation_failed").to_string();
                                    }
                                }
                                (Err(error), _) | (_, Err(error)) => {
                                    s.result_ok = false;
                                    s.result = error;
                                }
                            }
                        }
                        if !s.result.is_empty() {
                            if s.result_ok {
                                ui.text(&s.result).selectable().mono();
                            } else {
                                let danger = ui.theme().danger;
                                ui.text(&s.result).selectable().mono().text_color(danger);
                            }
                        }
                    }
                    WindowKind::FilterRules(s) => self.filter_rules_window(ui, s),
                    WindowKind::EtwEventDetail(s) => self.etw_event_detail_window(ui, window_id, s),
                    WindowKind::PortScan(s) => self.port_scan_window(ui, window_id, s),
                    WindowKind::TrafficDetails(s) => self.traffic_details_window(ui, window_id, s),
                    WindowKind::LocalIp(s) => self.local_ip_window(ui, s),
                    WindowKind::Settings => self.settings_window(ui),
                    WindowKind::Console => self.render_console(ui),
                    WindowKind::FeatureMap(s) => self.feature_map_window(ui, s),
                    WindowKind::Update(s) => self.update_window(ui, s),
                });
        });
        if let Some(key) = size_key {
            let (width, height) = ui.window_size();
            let maximized = ui.window_maximized();
            self.note_window_size(Some(key), width, height, maximized, ui);
        }
        self.render_page_dialog(ui);
        self.render_pending_dialog(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_dialogs_close_on_page_change_and_escape() {
        struct Page {
            app: App,
            opened: bool,
        }
        impl cpui::App for Page {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                if !self.opened {
                    self.opened = true;
                    self.app.open_page_dialog(
                        ui,
                        "Add Atom",
                        PageDialog::AddAtom {
                            name: String::new(),
                        },
                    );
                }
                self.app.render_page_dialog(ui);
            }
        }
        let Ok(mut target) = cpui::Offscreen::new(800.0, 600.0, 1.0) else {
            return;
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut page = Page {
            app: App::default(),
            opened: false,
        };
        ctx.frame(&mut target, &mut page);
        ctx.frame(&mut target, &mut page);
        assert!(page.app.page_dialogs.contains_key(&Window::MAIN));
        page.app.page = 1;
        ctx.frame(&mut target, &mut page);
        assert!(page.app.page_dialogs.is_empty());

        page.app.page = 0;
        page.opened = false;
        ctx.frame(&mut target, &mut page);
        assert!(page.app.page_dialogs.contains_key(&Window::MAIN));
        ctx.input.keys.push(Key::Escape);
        ctx.frame(&mut target, &mut page);
        assert!(page.app.page_dialogs.is_empty());
    }

    #[test]
    fn detail_window_title_includes_source_and_row_identifier() {
        let headers = vec!["时间".to_string(), "事件 ID".to_string()];
        let cells = vec!["2026-12-24 12:00:00".to_string(), "1001".to_string()];
        let title = detail_window_title("系统日志", &headers, &cells);
        assert!(title.contains("系统日志"));
        assert!(title.contains("2026-12-24 12:00:00"));
    }

    #[test]
    fn byte_selection_merges_ranges_and_tracks_membership() {
        let mut selection = ByteSelection::default();
        selection.extend(1..=3);
        selection.extend(5..=5);
        assert!(selection.contains(&2));
        assert!(!selection.contains(&4));
        assert!(selection.remove(&2));
        assert!(!selection.contains(&2));
        assert!(selection.insert(4));
        assert_eq!(selection.iter().collect::<Vec<_>>(), vec![1, 3, 4, 5]);
        assert_eq!(
            ByteSelection::from_range(0, 4).iter().collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        selection.clear();
        assert!(selection.is_empty());
    }

    #[test]
    fn memory_write_parser_handles_hex_and_sized_values() {
        assert_eq!(
            parse_mem_write_data("90 90 90/u1(0x01)/u2(0x0102)/u4(0x123)/u8(0x0102030405060708)")
                .unwrap(),
            vec![
                0x90, 0x90, 0x90, 0x01, 0x02, 0x01, 0x23, 0x01, 0x00, 0x00, 0x08, 0x07, 0x06, 0x05,
                0x04, 0x03, 0x02, 0x01
            ]
        );
        assert!(parse_mem_write_data("zz").is_err());
        assert!(parse_mem_write_data("u1(0x100)").is_err());
    }

    #[test]
    fn memory_hex_dump_formats_rows_and_ascii() {
        let text = mem_format_hex_dump(0x1000, &[0x41, 0x00, 0x7f], 16);
        assert!(text.starts_with("0000000000001000  41 00 7F "));
        assert!(text.trim_end().ends_with("A.."));
    }

    #[test]
    fn memory_unit_formats_endianness_signedness_and_edits() {
        let bytes = [0x01, 0x02, 0xFF, 0xFE];
        let mut edits = HashMap::new();
        assert_eq!(
            mem_format_unit(&bytes, &edits, false, false, false, 0, 2).0,
            "0201"
        );
        assert_eq!(
            mem_format_unit(&bytes, &edits, false, false, true, 0, 2).0,
            "0102"
        );
        assert_eq!(
            mem_format_unit(&bytes, &edits, true, false, false, 2, 2).0,
            "65279"
        );
        assert_eq!(
            mem_format_unit(&bytes, &edits, true, true, false, 2, 2).0,
            "-257"
        );
        assert_eq!(
            mem_format_unit(&[0xFE], &edits, true, true, false, 0, 1).0,
            "-2"
        );
        edits.insert(1, 0x9A);
        assert_eq!(
            mem_format_unit(&bytes, &edits, false, false, false, 0, 2),
            ("9A01".to_string(), true)
        );
    }

    #[test]
    fn memory_display_digit_order_matches_endianness() {
        assert_eq!(mem_clicked_digit_at(0, 4, true, 0), (0, false));
        assert_eq!(mem_clicked_digit_at(0, 4, true, 1), (0, true));
        assert_eq!(mem_clicked_digit_at(0, 4, false, 0), (3, false));
        assert_eq!(mem_clicked_digit_at(0, 4, false, 1), (3, true));
        assert_eq!(mem_clicked_digit_at(0, 4, false, 2), (2, false));
    }

    #[test]
    fn display_text_copy_maps_nonprintable_bytes_to_dots() {
        assert_eq!(
            mem_format_display_text(&[0x00, 0x41, 0x7F, 0x20, 0xFF, 0x0A]),
            ".A. .."
        );
    }

    #[test]
    fn paste_format_follows_last_mouse_area() {
        assert!(!mem_paste_as_text(false, false));
        assert!(mem_paste_as_text(true, false));
        assert!(mem_paste_as_text(false, true));
        assert!(!mem_paste_as_text(true, true));
    }

    #[test]
    fn cursor_copy_indices_are_single_byte() {
        let mut state = MemRwState::default();
        state.has_data = true;
        state.loaded_size = 8;
        state.bytes = vec![0; 8];
        state.unit_width = 4;
        state.hex_cursor = Some(2);
        assert_eq!(mem_hex_selection_indices(&state), vec![2]);
        state.hex_selection = [1usize, 2, 3].into_iter().collect();
        assert_eq!(mem_hex_selection_indices(&state), vec![1, 2, 3]);
    }

    #[test]
    fn visual_selection_follows_display_order_in_grouped_units() {
        let mut state = MemRwState::default();
        state.has_data = true;
        state.loaded_size = 8;
        state.bytes = vec![0; 8];
        state.unit_width = 4;
        let little = mem_visual_selection(&state, 3, 6);
        assert_eq!(little.iter().collect::<Vec<_>>(), vec![0, 1, 2, 3, 6, 7]);
        let within = mem_visual_selection(&state, 3, 1);
        assert_eq!(within.iter().collect::<Vec<_>>(), vec![1, 2, 3]);
        state.big_endian = true;
        let big = mem_visual_selection(&state, 3, 6);
        assert_eq!(big.iter().collect::<Vec<_>>(), vec![3, 4, 5, 6]);
    }

    #[test]
    fn memory_paste_starts_at_selection_and_truncates() {
        let mut state = MemRwState::default();
        state.has_data = true;
        state.loaded_size = 4;
        state.bytes = vec![0; 4];
        state.hex_cursor = Some(3);
        state.hex_selection = [1usize, 2, 3].into_iter().collect();
        let written = mem_paste_bytes(&mut state, &[0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
        assert_eq!(written, 3);
        assert_eq!(state.edits.get(&1), Some(&0xAA));
        assert_eq!(state.edits.get(&2), Some(&0xBB));
        assert_eq!(state.edits.get(&3), Some(&0xCC));
        assert_eq!(state.undo_stack.len(), 1);
        assert!(state.hex_selection.is_empty());
        assert_eq!(state.hex_cursor, Some(3));
    }

    #[test]
    fn selection_mode_typing_starts_at_selection_beginning() {
        let mut state = MemRwState::default();
        state.has_data = true;
        state.loaded_size = 8;
        state.bytes = vec![0; 8];
        state.hex_selection = [2usize, 3, 5].into_iter().collect();
        state.hex_cursor = None;
        assert_eq!(mem_begin_typing(&mut state), Some(2));
        assert!(state.hex_selection.is_empty());
        assert_eq!(state.hex_cursor, Some(2));
        assert!(!state.hex_low_nibble);
        assert!(state.text_mode == false);
    }

    #[test]
    fn memory_paste_hex_normalization_accepts_arrays() {
        let normalized = mem_normalize_paste_hex("0x90, 0x90, 0x01");
        assert_eq!(
            parse_mem_write_data(&normalized).unwrap(),
            vec![0x90, 0x90, 0x01]
        );
    }

    #[test]
    fn memory_text_encodings_roundtrip() {
        let unicode = "Hello 你好";
        for encoding in [0usize, 3, 4] {
            let encoded = mem_encode_text(unicode, encoding).unwrap();
            assert_eq!(mem_decode_text(&encoded, encoding), unicode);
        }
        for encoding in [1usize, 2] {
            let encoded = mem_encode_text("Hello", encoding).unwrap();
            assert_eq!(mem_decode_text(&encoded, encoding), "Hello");
        }
    }

    #[test]
    fn hex_undo_restores_previous_edit_state() {
        let mut edits = HashMap::new();
        let mut undo = Vec::new();
        let previous = edits.get(&1).copied();
        edits.insert(1, 0x41);
        undo.push(vec![(1, previous)]);
        assert!(hex_undo_edit(&mut edits, &mut undo));
        assert!(!edits.contains_key(&1));
        assert!(!hex_undo_edit(&mut edits, &mut undo));
    }

    #[test]
    fn file_hex_commit_writes_edits_and_keeps_buffer_in_sync() {
        let path =
            std::env::temp_dir().join(format!("opensysview-filerw-{}.bin", std::process::id()));
        std::fs::write(&path, [0x11u8, 0x22, 0x33]).unwrap();
        let mut state = MemRwState::default();
        state.file_mode = true;
        state.path = path.to_string_lossy().into_owned();
        state.addr = "0".into();
        state.size = "0x10".into();
        let bytes =
            crate::windows::memory::memory_backend::file_read_range(&state.path, 0, 0x10).unwrap();
        state.loaded_addr = 0;
        state.loaded_size = bytes.len();
        state.bytes = bytes;
        state.has_data = true;
        state.edits.insert(0, 0xAA);
        state.edits.insert(2, 0xCC);
        assert_eq!(mem_commit_hex_edits(&mut state, 0).unwrap(), 2);
        assert_eq!(std::fs::read(&path).unwrap(), vec![0xAA, 0x22, 0xCC]);
        assert_eq!(state.bytes, vec![0xAA, 0x22, 0xCC]);
        assert!(state.edits.is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
