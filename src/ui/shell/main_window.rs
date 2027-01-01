use cpui::t;
use cpui::{Bitmap, IconName, Style, Ui};

use crate::app::App;

fn short_timestamp(full: &str) -> String {
    let full = full.trim();
    if full.len() > 16 && full.as_bytes().get(4) == Some(&b'-') {
        full[..16].to_owned()
    } else {
        full.to_owned()
    }
}

fn executable_timestamp() -> Option<u64> {
    use std::io::{Read, Seek, SeekFrom};
    let path = std::env::current_exe().ok()?;
    let mut file = std::fs::File::open(path).ok()?;
    let mut dos = [0u8; 0x40];
    file.read_exact(&mut dos).ok()?;
    if &dos[0..2] != b"MZ" {
        return None;
    }
    let pe_offset = u32::from_le_bytes(dos[0x3c..0x40].try_into().ok()?);
    file.seek(SeekFrom::Start(u64::from(pe_offset))).ok()?;
    let mut header = [0u8; 12];
    file.read_exact(&mut header).ok()?;
    if &header[0..4] != b"PE\0\0" {
        return None;
    }
    let timestamp = u32::from_le_bytes(header[8..12].try_into().ok()?);
    (timestamp != 0).then_some(u64::from(timestamp))
}

fn last_updated_times() -> (&'static str, &'static str) {
    static TIMES: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    let (short, full) = TIMES.get_or_init(|| {
        let ticks = executable_timestamp()
            .map(crate::domain::time::unix_secs_to_filetime_ticks)
            .or_else(|| {
                std::env::current_exe()
                    .ok()
                    .and_then(|path| std::fs::metadata(path).ok())
                    .and_then(|meta| meta.modified().ok())
                    .map(crate::domain::time::system_time_to_filetime_ticks)
            });
        let full = ticks
            .map(crate::windows::format_local_filetime_dash)
            .unwrap_or_else(|| "-".to_owned());
        (short_timestamp(&full), full)
    });
    (short.as_str(), full.as_str())
}

impl App {
    fn render_titlebar_shell(
        &mut self,
        ui: &mut Ui<'_>,
        icon: Option<&Bitmap>,
        resizable: bool,
        compact: bool,
        content: impl FnOnce(&mut Ui<'_>),
    ) {
        let maximized = ui.window_maximized();
        let minimize_tip = t!("minimize").to_string();
        let (max_icon, max_tip) = if maximized {
            (IconName::WindowRestore, t!("restore").to_string())
        } else {
            (IconName::WindowMaximize, t!("maximize").to_string())
        };
        let close_tip = t!("close").to_string();
        let spec = crate::ui::theme::spec().titlebar;
        let controls = crate::ui::theme::titlebar_control_colors();
        let emblem =
            crate::ui::theme::titlebar_emblem_asset().and_then(|path| self.icons.get(path));
        let icon_size = if controls.is_some() { 18.0 } else { 16.0 };
        ui.row()
            .w_fill()
            .h(spec.height)
            .gap(8.0)
            .pl(spec.pad_left)
            .items_center()
            .bg(spec.bg)
            .backdrop_blur(crate::ui::theme::chrome_blur())
            .drag_window()
            .children(|ui| {
                if let Some(icon) = icon {
                    ui.image(icon).size(icon_size, icon_size);
                }
                content(ui);
                if let Some(emblem) = emblem.as_ref() {
                    // 保留徽标原始宽高比，高度沿用标题栏徽标的标准高度。
                    let (bitmap_width, bitmap_height) = emblem.size();
                    let emblem_width = if bitmap_height > 0 {
                        34.0 * bitmap_width as f32 / bitmap_height as f32
                    } else {
                        112.0
                    };
                    ui.image(emblem).size(emblem_width, 34.0);
                }
                ui.spacer();
                if !compact
                    && let Some(pattern) = crate::ui::theme::titlebar_pattern_asset()
                        .and_then(|path| self.icons.get(path))
                {
                    ui.image(&pattern).size(104.0, 35.0);
                }
                if let Some(ctrl) = controls {
                    ui.row().gap(5.0).pr(6.0).items_center().children(|ui| {
                        let framed = |ui: &mut Ui<'_>, icon: IconName, tip: &str| {
                            let response = ui
                                .container(
                                    Style::row()
                                        .w(34.0)
                                        .h(22.0)
                                        .items_center()
                                        .justify_center()
                                        .rounded(5.0)
                                        .bg(ctrl.bg)
                                        .border(1.0, ctrl.border),
                                )
                                .hover(move |style| {
                                    style.bg(ctrl.hover_bg).border(1.0, ctrl.border)
                                })
                                .active(move |style| {
                                    style.bg(ctrl.active_bg).border(1.0, ctrl.border)
                                })
                                .children_with_response(|ui| {
                                    crate::ui::theme::paint_button_decor(ui, 22.0);
                                    ui.icon(icon).size(13.0).text_color(ctrl.icon);
                                })
                                .1;
                            ui.tooltip(&response, tip);
                            response
                        };
                        if resizable {
                            if framed(ui, IconName::Minus, &minimize_tip).clicked() {
                                ui.minimize_window();
                            }
                            if framed(ui, max_icon, &max_tip).clicked() {
                                ui.set_window_maximized(!maximized);
                            }
                        }
                        let close_icon = if resizable {
                            Some(IconName::Close)
                        } else {
                            None
                        };
                        if let Some(close_icon) = close_icon
                            && framed(ui, close_icon, &close_tip).clicked()
                        {
                            ui.request_close();
                        }
                    });
                    return;
                }
                if resizable {
                    if ui
                        .button("")
                        .icon(IconName::Minus)
                        .small()
                        .ghost()
                        .tooltip(minimize_tip)
                        .clicked()
                    {
                        ui.minimize_window();
                    }
                    if ui
                        .button("")
                        .icon(max_icon)
                        .small()
                        .ghost()
                        .tooltip(max_tip)
                        .clicked()
                    {
                        ui.set_window_maximized(!maximized);
                    }
                }
                let close_hovered =
                    ui.local_mut(("titlebar_close_hovered",), || false, |value| *value);
                let close = ui
                    .container(
                        Style::row()
                            .w(spec.close_width)
                            .h(spec.height)
                            .items_center()
                            .justify_center(),
                    )
                    .hover(|style| style.bg(spec.close_hover_bg))
                    .active(|style| style.bg(spec.close_active_bg))
                    .children_with_response(|ui| {
                        ui.icon(IconName::Close)
                            .size(12.0)
                            .text_color(if close_hovered {
                                spec.close_icon_hover
                            } else {
                                spec.close_icon
                            });
                    });
                let close_response = close.1;
                ui.tooltip(&close_response, close_tip);
                if close_response.hovered() != close_hovered {
                    ui.local_mut(
                        ("titlebar_close_hovered",),
                        || false,
                        |value| {
                            *value = close_response.hovered();
                        },
                    );
                    ui.request_repaint();
                }
                if close_response.clicked() {
                    ui.request_close();
                }
            });
    }

    pub fn render_window_titlebar(
        &mut self,
        ui: &mut Ui<'_>,
        title: &str,
        icon: Option<&Bitmap>,
        resizable: bool,
    ) {
        let spec = crate::ui::theme::spec().titlebar;
        self.render_titlebar_shell(ui, icon, resizable, false, |ui| {
            ui.text(title)
                .text_size(spec.title_size)
                .text_color(spec.fg)
                .truncate();
        });
    }

    pub fn render_titlebar(&mut self, ui: &mut Ui<'_>) {
        let icon = self.icons.app();
        let spec = crate::ui::theme::spec().titlebar;
        if let Some(hidden) = crate::windows::system::stealth::hidden_title() {
            self.render_titlebar_shell(ui, icon.as_ref(), true, false, move |ui| {
                ui.text(hidden)
                    .text_size(spec.title_size)
                    .text_color(spec.fg)
                    .truncate();
            });
            return;
        }
        let compact = ui.available_width() < 840.0;
        let (updated, full_updated) = last_updated_times();
        let version = env!("CARGO_PKG_VERSION");
        let bits = usize::BITS;
        self.render_titlebar_shell(ui, icon.as_ref(), true, compact, move |ui| {
            let secondary_size = (spec.title_size - 0.5).max(10.0);
            ui.text("OpenSysView")
                .font_semibold()
                .text_size(spec.title_size + 0.5)
                .text_color(spec.fg);
            ui.container(
                Style::row()
                    .h(20.0)
                    .px(7.0)
                    .rounded(6.0)
                    .items_center()
                    .bg(spec.fg.alpha(0.08))
                    .border(1.0, spec.fg.alpha(0.16)),
            )
            .children(|ui| {
                ui.text(t!("titlebar_version", version = version, bits = bits))
                    .text_size(secondary_size)
                    .text_color(spec.fg.alpha(0.82));
            });
            ui.container(Style::row().w(1.0).h(14.0).bg(spec.fg.alpha(0.16)))
                .children(|_| {});
            let updated_text = if compact {
                updated.to_owned()
            } else {
                t!("titlebar_updated", time = updated).to_string()
            };
            let response = ui
                .row()
                .gap(4.0)
                .items_center()
                .children_with_response(|ui| {
                    ui.icon(IconName::Clock)
                        .size(11.0)
                        .text_color(spec.fg.alpha(0.55));
                    ui.text(updated_text)
                        .text_size(secondary_size)
                        .text_color(spec.fg.alpha(0.66))
                        .truncate();
                })
                .1;
            let tip = t!("titlebar_updated_tooltip", time = full_updated).to_string();
            ui.tooltip(&response, &tip);
        });
    }

    pub fn main_ui(&mut self, ui: &mut Ui<'_>) {
        crate::ui::theme::sync_button_ornament(ui, &mut self.icons);
        ui.column().fill().gap(0).children(|ui| {
            crate::ui::theme::paint_window_backdrop(ui, &mut self.icons);
            self.render_titlebar(ui);
            self.render_menubar(ui);
            self.render_toolbar(ui);
            self.render_main_tabs(ui);
            self.refresh_on_page_enter();
            let page = self.page;
            let mut console_h = self.console_height;
            if self.console_open && !self.settings.console_float {
                ui.resizable(&mut console_h)
                    .vertical()
                    .size_second()
                    .min(80.0)
                    .min_rest(160.0)
                    .first(|ui| {
                        ui.column()
                            .w_fill()
                            .h_fill()
                            .gap(0)
                            .overflow_hidden()
                            .children(|ui| match page {
                                0 => self.process_page(ui),
                                1 => self.kernel_page(ui),
                                2 => self.coder_page(ui),
                                3 => self.scanner_page(ui),
                                4 => self.utilities_page(ui),
                                5 => self.toolbox_page(ui),
                                _ => self.toolbox_page(ui),
                            });
                    })
                    .second(|ui| {
                        self.render_console(ui);
                    });
                self.console_height = console_h;
            } else {
                ui.column()
                    .w_fill()
                    .h_fill()
                    .gap(0)
                    .overflow_hidden()
                    .children(|ui| match page {
                        0 => self.process_page(ui),
                        1 => self.kernel_page(ui),
                        2 => self.coder_page(ui),
                        3 => self.scanner_page(ui),
                        4 => self.utilities_page(ui),
                        5 => self.toolbox_page(ui),
                        _ => self.toolbox_page(ui),
                    });
            }
            self.render_statusbar(ui);
            crate::ui::theme::paint_main_overlay(ui, &mut self.icons);
        });
    }
}

impl App {
    pub fn refresh_on_page_enter(&mut self) {
        if self.last_refreshed_page == Some(self.page) {
            return;
        }
        self.last_refreshed_page = Some(self.page);
        self.admin_hint.reset_latch();
        if self.page == 0 {
            let request = crate::application::process::ProcessRefreshRequest::new(
                crate::application::process::RefreshReason::PageEnter,
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "process",
                entry: "page_enter",
            });
            let _ = self.execute_passive(
                Ok(request),
                crate::application::operation::PassiveOrigin::PageEnter { page: 0 },
            );
        } else if self.page == 1 {
            self.last_refreshed_kernel = None;
        } else if self.page == 4 {
            self.last_refreshed_log = None;
        }
    }

    fn submit_kernel_table_job(
        &mut self,
        table: crate::windows::kernel::driver_control::KernelTable,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        use crate::windows::kernel::driver_control::KernelTable;
        if table == KernelTable::Spi {
            self.submit_data_job(
                DataJobKey::SpiList,
                || crate::windows::network::spi::rows().map(DataJobValue::SpiRows),
                true,
            );
            return;
        }
        self.submit_data_job(
            DataJobKey::KernelTable(table),
            move || {
                crate::application::kernel::actions::kernel_table_rows(table)
                    .map(DataJobValue::KernelTableRows)
            },
            true,
        );
    }

    pub(crate) fn refresh_defender_processes(&mut self) {
        let request =
            crate::application::security::DefenderProcessesRefreshRequest { origin: None };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_defender_processes_job(&mut self) {
        use crate::services::background::{DataJobKey, DataJobValue};
        self.submit_data_job(
            DataJobKey::SecurityDefender,
            || {
                crate::windows::security::services::defender_service_rows()
                    .map(DataJobValue::SecurityDefender)
            },
            true,
        );
    }

    pub(crate) fn refresh_defender_exclusions(&mut self) {
        let request =
            crate::application::security::DefenderExclusionsRefreshRequest { origin: None };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_defender_exclusions_job(&mut self) {
        use crate::services::background::{DataJobKey, DataJobValue};
        self.submit_data_job(
            DataJobKey::SecurityDefenderExcl,
            || {
                crate::windows::security::security::defender_exclusions()
                    .map(DataJobValue::SecurityDefenderExcl)
            },
            true,
        );
    }

    pub fn refresh_kernel_tab(&mut self, west: &str, north: &str) {
        if self
            .last_refreshed_kernel
            .as_ref()
            .is_some_and(|(last_west, last_north)| last_west == west && last_north == north)
        {
            return;
        }
        let request = crate::application::kernel::KernelTabRefreshRequest::new(west, north)
            .with_origin(crate::application::operation::UiOrigin {
                page: "kernel",
                entry: "tab_refresh",
            });
        let _ = self.execute_passive(
            Ok(request),
            crate::application::operation::PassiveOrigin::KernelTab {
                west: west.to_owned(),
                north: north.to_owned(),
            },
        );
    }

    pub(crate) fn refresh_kernel_tab_job(&mut self, west: &str, north: &str) {
        self.last_refreshed_kernel = Some((west.to_owned(), north.to_owned()));
        use crate::windows::kernel::driver_control::KernelTable;
        match (west, north) {
            ("network", "hosts") => {
                self.refresh_hosts_tabs();
                self.k_hosts_loaded = None;
            }
            ("entry", "sysinfo") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::KernelSystemInfo,
                    || -> Result<DataJobValue, crate::application::error::AppError> {
                        Ok(DataJobValue::KernelSystemInfo(
                            crate::windows::kernel::system::system_info(),
                        ))
                    },
                    true,
                );
            }
            ("driver", "unloaded") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                let source = crate::windows::kernel::drivers::UnloadedDriverSource::from_index(
                    self.k_unloaded_source,
                );
                self.submit_data_job(
                    DataJobKey::KernelUnloadedDrivers,
                    move || {
                        crate::application::kernel::actions::unloaded_drivers(source)
                            .map(DataJobValue::KernelUnloadedDrivers)
                    },
                    true,
                );
            }
            ("driver", "drivers") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::KernelDrivers,
                    || {
                        crate::windows::kernel::drivers::loaded_drivers()
                            .map(DataJobValue::KernelDrivers)
                    },
                    true,
                );
            }
            ("object", "types") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::ObjectTypes,
                    || {
                        crate::windows::system::objects::object_types()
                            .map(DataJobValue::ObjectTypes)
                    },
                    true,
                );
            }
            ("object", "sections") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::ObjectSections,
                    || {
                        crate::windows::system::objects::memory_sections()
                            .map(DataJobValue::ObjectSections)
                    },
                    true,
                );
            }
            ("object", "callbacks") => self.submit_kernel_table_job(KernelTable::ObjectCallbacks),
            ("object", "handles") => self.submit_kernel_table_job(KernelTable::SystemHandles),
            ("security", "av") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::SecurityAv,
                    || {
                        crate::windows::security::security::antivirus_products()
                            .map(DataJobValue::SecurityAv)
                    },
                    true,
                );
            }
            ("security", "update") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::SecurityUpdate,
                    || {
                        crate::windows::security::security::update_pause_rows()
                            .map(DataJobValue::SecurityUpdate)
                    },
                    true,
                );
            }
            ("security", "defender") => {
                self.refresh_defender_processes_job();
                self.refresh_defender_exclusions_job();
            }
            ("security", "hyperv") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::SecurityHyperV,
                    || {
                        crate::windows::security::security::hyperv_status()
                            .map(DataJobValue::SecurityHyperV)
                    },
                    true,
                );
            }
            ("hotkey", "") => self.submit_kernel_table_job(KernelTable::Hotkeys),
            ("io", "ssdt") => self.submit_kernel_table_job(KernelTable::Ssdt),
            ("io", "shadow") => self.submit_kernel_table_job(KernelTable::ShadowSsdt),
            ("io", "idt") => self.submit_kernel_table_job(KernelTable::Idt),
            ("io", "gdt") => self.submit_kernel_table_job(KernelTable::Gdt),
            ("notify", "callbacks") => self.submit_kernel_table_job(KernelTable::NotifyCallbacks),
            ("notify", "filters") => self.submit_kernel_table_job(KernelTable::NotifyFilters),
            ("notify", "minifilters") => {
                self.submit_kernel_table_job(KernelTable::NotifyMinifilters);
            }
            ("notify", "timers") => self.submit_kernel_table_job(KernelTable::NotifyTimers),
            ("notify", "workers") => self.submit_kernel_table_job(KernelTable::NotifyWorkers),
            ("gui", "msgHook") => self.submit_kernel_table_job(KernelTable::GuiMessageHooks),
            ("gui", "evtHook") => self.submit_kernel_table_job(KernelTable::GuiEventHooks),
            ("gui", "wndTimer") => self.submit_kernel_table_job(KernelTable::GuiWindowTimers),
            ("gui", "handles") => self.submit_kernel_table_job(KernelTable::GuiHandles),
            ("network", "wfpfilters") => self.submit_kernel_table_job(KernelTable::WfpFilters),
            ("network", "wfpcallouts") => self.submit_kernel_table_job(KernelTable::WfpCallouts),
            ("network", "afd") => self.submit_kernel_table_job(KernelTable::Afd),
            ("network", "tdx") => self.submit_kernel_table_job(KernelTable::Tdx),
            ("network", "nsiproxy") => self.submit_kernel_table_job(KernelTable::NsiProxy),
            ("network", "tcpip") => self.submit_kernel_table_job(KernelTable::Tcpip),
            ("network", "ndis") => self.submit_kernel_table_job(KernelTable::Ndis),
            ("network", "spi") => self.submit_kernel_table_job(KernelTable::Spi),
            ("debug", "callbacks") => self.submit_kernel_table_job(KernelTable::DebugCallbacks),
            ("debug", "exceptions") => self.submit_kernel_table_job(KernelTable::DebugExceptions),
            ("monitor", _) => {}
            ("startup", "startup") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::StartupItems,
                    || {
                        crate::windows::security::startup::startup_tree()
                            .map(DataJobValue::StartupItems)
                    },
                    true,
                );
            }
            ("startup", "tasks") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::ScheduledTasks,
                    || {
                        crate::windows::security::tasks::task_list()
                            .map(DataJobValue::ScheduledTasks)
                    },
                    true,
                );
            }
            ("startup", "services") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::Services,
                    || {
                        crate::windows::security::services::service_rows()
                            .map(DataJobValue::Services)
                    },
                    true,
                );
            }
            ("startup", "hijack") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::Hijack,
                    || crate::windows::security::startup::hijack_tree().map(DataJobValue::Hijack),
                    true,
                );
            }
            ("memory", "layout") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::MemoryLayout,
                    move || -> Result<DataJobValue, crate::application::error::AppError> {
                        Ok(DataJobValue::MemoryLayout(
                            crate::windows::memory::memory::memory_layout_tree(),
                        ))
                    },
                    true,
                );
            }
            ("network", "port") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                let process_cache = self.port_process_cache();
                self.submit_data_job(
                    DataJobKey::NetworkPorts,
                    move || {
                        crate::windows::network::network::port_rows_with_cache(Some(&process_cache))
                            .map(DataJobValue::NetworkPorts)
                    },
                    true,
                );
            }
            ("network", "route") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::NetworkRoutes,
                    || {
                        crate::windows::network::network::route_rows()
                            .map(DataJobValue::NetworkRoutes)
                    },
                    true,
                );
            }
            ("network", "firewall") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::FirewallRules,
                    || {
                        crate::windows::network::network::firewall_rule_rows()
                            .map(DataJobValue::FirewallRules)
                    },
                    true,
                );
            }
            ("storage", "files") => self.refresh_storage_files(),
            ("storage", "registry") => self.refresh_storage_registry(),
            ("storage", "unlock") => self.refresh_storage_unlock(),
            ("storage", "pending") => self.refresh_storage_pending(),
            ("memory", "stats") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::MemoryStats,
                    || {
                        crate::windows::memory::memory::memory_stats()
                            .map(DataJobValue::MemoryStats)
                    },
                    true,
                );
            }
            ("gui", "windows") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::GuiWindows,
                    || -> Result<DataJobValue, crate::application::error::AppError> {
                        Ok(DataJobValue::GuiWindows(
                            crate::windows::system::gui::windows(),
                        ))
                    },
                    true,
                );
            }
            ("gui", "atoms") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::GuiAtoms,
                    || -> Result<DataJobValue, crate::application::error::AppError> {
                        Ok(DataJobValue::GuiAtoms(crate::windows::system::gui::atoms()))
                    },
                    true,
                );
            }
            ("notify", "sysThreads") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                self.submit_data_job(
                    DataJobKey::KernelSysThreads,
                    || -> Result<DataJobValue, crate::application::error::AppError> {
                        Ok(DataJobValue::KernelSysThreads(
                            crate::windows::process::system_threads::system_threads(),
                        ))
                    },
                    true,
                );
            }
            ("entry", "hardware") => {
                use crate::services::background::{DataJobKey, DataJobValue};
                if self.k_hardware_loaded
                    || self.k_hardware_loading
                    || self.data_jobs.is_pending(&DataJobKey::KernelHardwareInfo)
                {
                    return;
                }
                self.k_hardware_loading = true;
                self.k_hardware_text.clear();
                self.submit_data_job(
                    DataJobKey::KernelHardwareInfo,
                    || {
                        crate::windows::kernel::hardware::hardware_info()
                            .map(DataJobValue::KernelHardwareInfo)
                    },
                    true,
                );
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod titlebar_tests {
    use super::short_timestamp;

    #[test]
    fn short_timestamp_keeps_minute_precision() {
        assert_eq!(short_timestamp("2027-01-01 08:11:07"), "2027-01-01 08:11");
        assert_eq!(short_timestamp("2027-01-01 08:11"), "2027-01-01 08:11");
        assert_eq!(short_timestamp("-"), "-");
    }
}
