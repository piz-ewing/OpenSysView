use cpui::t;
use cpui::{
    App as CpuiApp, AppControl, Edges, FileDialog, Place, Sort, SortDirection, ToastPosition, Ui,
    Waker, Window,
};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::mem;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::commands::Command;
use crate::data::Data;
use crate::domain::lifecycle::ProcessLifecycle;
use crate::domain::process::{
    self as process_domain, ProcessNode, ProcessSignatureTarget, ProcessView, ProcessViewKey,
};
use crate::domain::process_details::{ProcessDetails, ProcessDetailsScope};
use crate::domain::scanner::Report;
use crate::domain::signature;
use crate::messages::{language_tag, tr};

use crate::services::background::Wake;
use crate::services::config::{
    AppConfig, SettingsState, SortPreference, WindowSizePreference, config_path,
};
use crate::services::export::{Exporter, render_table_html, render_table_json, render_table_text};
use crate::services::logs;
use crate::services::process::{ProcessService, ProcessSnapshot};
use crate::services::scanner::ScannerService;
use crate::services::system::{CollectOutcome, CollectProgress};
use crate::ui::dialogs::{self, APP_DIALOG_KEY};
use crate::ui::icons::Icons;
use crate::ui::theme;
use crate::ui::toast::{ToastLevel, ToastMessage};
use crate::ui::windows::process_properties::FilteredPropTableCache;
use crate::ui::windows::{MemRwState, WindowKind, WindowState};
use crate::windows::process::process::format_rate;
use crate::windows::process::process_details::query_scoped_cancellable as query_process_details_scoped_cancellable;
use crate::windows::process::process_icons::icon_for_path;
use crate::windows::storage::cleaner::{ActiveCleanTask, JunkCluster};
use crate::windows::storage::tool_repo::ActiveToolTask;
use crate::windows::system::desktop::{self, Restart};
use crate::windows::system::locator::{LocateEvent, Locator, WindowFlash};
use crate::windows::system::pe_resources::ResourceKey;
use crate::windows::system::window::{cascade_step_logical, primary_work_area_logical};

mod jobs;
pub(crate) mod kernel_adapter;
mod mcp;
mod operations;
mod state;
mod toast;
mod update;
mod window_state;

pub enum SignatureVerifyContext {
    Modules {
        pid: u32,
    },
    Processes {
        targets: Vec<ProcessSignatureTarget>,
    },
}

pub struct PendingAutoSignatureVerify {
    pub paths: Vec<String>,
    pub context: SignatureVerifyContext,
}

fn sort_from_preference(preference: SortPreference) -> Sort {
    Sort {
        column: preference.column,
        direction: if preference.descending {
            SortDirection::Descending
        } else {
            SortDirection::Ascending
        },
    }
}

fn sort_to_preference(sort: Sort) -> SortPreference {
    SortPreference {
        column: sort.column,
        descending: sort.direction == SortDirection::Descending,
    }
}

pub fn window_title() -> String {
    if let Some(title) = crate::windows::system::stealth::hidden_title() {
        return title.to_owned();
    }
    t!(
        "window-title",
        version = env!("CARGO_PKG_VERSION"),
        bits = usize::BITS
    )
    .to_string()
}

pub const MAIN_TABS: &[(usize, &str)] = &[
    (0, "进程"),
    (1, "内核"),
    (2, "编程助手"),
    (3, "文件扫描"),
    (4, "系统检测"),
    (5, "工具库"),
];

pub const SCAN_TABLE_KEYS: &[&str] = &[
    "scanGeneral",
    "summaryUp",
    "summaryDown",
    "headers",
    "sections",
    "importTable",
    "importFuncs",
    "exportTable",
    "exportFuncs",
    "scanElfSummary",
    "scanElfHeader",
    "scanElfPrograms",
    "scanElfSections",
    "scanElfSymbols",
    "scanElfDynamic",
    "scanElfNotes",
    "scanElfRelocs",
    "scanMachOSummary",
    "scanMachOHeader",
    "scanMachOLoad",
    "scanMachOSegments",
    "scanMachOSections",
    "scanMachOSymbols",
    "scanMachORelocs",
    "scanStringsGeneral",
    "scanStringsPE",
    "scanStringsElf",
    "scanStringsMachO",
    "reloc",
    "relocItems",
    "debug",
    "resources",
    "scanPeDataDir",
    "scanDelayImport",
    "scanLoadConfig",
    "scanDotNetFields",
    "scanDotNetStreams",
];

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct NavLocation {
    page: usize,
    kernel_tab: usize,
    kernel_north: Vec<usize>,
    coder_tab: usize,
    scan_type: usize,
    scan_left: [usize; 4],
    util_tab: usize,
    util_log_tab: usize,
    rev_tab: usize,
    proc_filter_type: usize,
    proc_filter: String,
    proc_regex: bool,
    proc_tree: bool,
    proc_selected: Option<usize>,
    proc_selected_id: Option<String>,
    proc_selected_info: Option<(u32, String)>,
}

impl NavLocation {
    /// The feature-map destination: main page plus the active sub-tab.
    fn target(&self) -> (usize, usize, usize) {
        match self.page {
            1 => (
                1,
                self.kernel_tab,
                self.kernel_north.get(self.kernel_tab).copied().unwrap_or(0),
            ),
            2 => (2, self.coder_tab, 0),
            3 => (
                3,
                self.scan_type,
                self.scan_left.get(self.scan_type).copied().unwrap_or(0),
            ),
            4 => (
                4,
                self.util_tab,
                if self.util_tab == 0 {
                    self.util_log_tab
                } else {
                    0
                },
            ),
            5 => (5, self.rev_tab, 0),
            other => (other, 0, 0),
        }
    }
}

pub enum PendingDialogAction {
    RestartPrivileges,
    RestartPrivilegesForKernelMode {
        use_defaults: bool,
    },
    RestartAppearance,
    ResetConfig,
    EnterKernelMode {
        use_defaults: bool,
    },
    EnterKernelModeWithCommand {
        use_defaults: bool,
    },
    EnableCommandLoadMode,
    ExitKernelMode,
    OpenDriverSettings,
    OpenOffsetSettings,
    DeleteEnvironmentVariable {
        pid: u32,
        name: String,
    },
    DeleteResource {
        path: String,
        key: ResourceKey,
    },
    StorageDelete {
        path: String,
        permanent: bool,
    },
    StorageDeleteRegistryKey {
        path: String,
    },
    StorageDeleteRegistryValue {
        key_path: String,
        name: String,
    },
    StorageRemovePending {
        index: Option<usize>,
    },
    DeleteService {
        name: String,
    },
    DeleteStartupItem {
        id: String,
    },
    DeleteHijackItem {
        id: String,
    },
    DeleteTask {
        path: String,
    },
    DeleteFirewallRule {
        name: String,
    },
    DefenderRealtime(bool),
    ClearSymbolPath,
    DefenderTempDisable,
    DefenderPermanentDisable,
    DefenderRestore,
    RemoveObjectCallback {
        handle: String,
        entry: String,
    },
    DeleteRoute {
        destination: String,
        mask: String,
        gateway: String,
        interface_index: u32,
        metric: u32,
    },
}

pub enum CliAction {
    Scan(String),
    Unlock(String),
}

type UnlockTask = crate::services::background::OneShot<(
    String,
    Result<(usize, usize), crate::application::error::AppError>,
)>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FilterSelectionReturn {
    /// Esc 离开过滤框：不恢复任何选中项。
    Clear,
    /// Backspace 删空过滤词：优先恢复过滤前的选中项。
    Restore,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MonitorRule {
    #[serde(default)]
    pub field: String,
    #[serde(default)]
    pub condition: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub logic: String,
}

enum PageEditInput {
    Text(String),
    Backspace,
}

pub enum BackgroundFileKind {
    Export,
    Dump,
    Inject,
    ModifyIcon,
}

pub struct BackgroundFileJob {
    job: crate::services::background::OneShot<Result<String, crate::application::error::AppError>>,
    kind: BackgroundFileKind,
    /// 发起该后台任务的窗口；窗口关闭后结果提示回退到主窗口。
    window: Window,
}

/// 全局控制台的输出行过滤条件（由 `| grep ...` 管道生成）。
#[derive(Clone, Debug)]
pub struct ConsoleLineFilter {
    regex: regex::Regex,
    invert: bool,
}

impl ConsoleLineFilter {
    pub fn new(
        pattern: &str,
        ignore_case: bool,
        invert: bool,
        fixed: bool,
    ) -> Result<Self, String> {
        let source = if fixed {
            regex::escape(pattern)
        } else {
            pattern.to_owned()
        };
        let regex = regex::RegexBuilder::new(&source)
            .case_insensitive(ignore_case)
            .build()
            .map_err(|error| error.to_string())?;
        Ok(Self { regex, invert })
    }

    pub fn matches(&self, line: &str) -> bool {
        self.regex.is_match(line) != self.invert
    }
}

/// 全局控制台的异步命令任务，完成后把输出行回填到 console_output。
pub struct ConsoleJob {
    pub job: crate::services::background::OneShot<
        Result<Vec<String>, crate::application::error::AppError>,
    >,
    pub filters: Vec<ConsoleLineFilter>,
}

struct WakeTickerEntry {
    waker: Waker,
    interval: Duration,
    next: Instant,
    stop: Arc<AtomicBool>,
}

struct WakeTickerScheduler {
    entries: Mutex<Vec<WakeTickerEntry>>,
    wakeup: Condvar,
}

/// 所有周期唤醒共用一个调度线程，避免每个 ticker 占用一个 sleeping OS 线程。
fn wake_ticker_scheduler() -> &'static Arc<WakeTickerScheduler> {
    static SCHEDULER: OnceLock<Arc<WakeTickerScheduler>> = OnceLock::new();
    SCHEDULER.get_or_init(|| {
        let scheduler = Arc::new(WakeTickerScheduler {
            entries: Mutex::new(Vec::new()),
            wakeup: Condvar::new(),
        });
        let thread_scheduler = Arc::clone(&scheduler);
        let _ = std::thread::Builder::new()
            .name("opensysview-wake-ticker".into())
            .spawn(move || {
                let mut entries = thread_scheduler
                    .entries
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                loop {
                    entries.retain(|entry| !entry.stop.load(Ordering::Relaxed));
                    let Some(next_deadline) = entries.iter().map(|entry| entry.next).min() else {
                        entries = thread_scheduler
                            .wakeup
                            .wait(entries)
                            .unwrap_or_else(|error| error.into_inner());
                        continue;
                    };
                    let now = Instant::now();
                    if now < next_deadline {
                        let timeout = next_deadline.saturating_duration_since(now);
                        entries = thread_scheduler
                            .wakeup
                            .wait_timeout(entries, timeout)
                            .map(|(guard, _)| guard)
                            .unwrap_or_else(|error| error.into_inner().0);
                        continue;
                    }
                    for entry in entries.iter_mut() {
                        if entry.next <= now {
                            entry.waker.wake();
                            entry.next = now + entry.interval;
                        }
                    }
                }
            });
        scheduler
    })
}

pub struct PendingDialog {
    pub window: Window,
    pub title: String,
    pub body: String,
    pub confirm: bool,
    pub action: PendingDialogAction,
}

const ADMIN_PULSE_DURATION: Duration = Duration::from_millis(1200);
const ADMIN_PULSE_STEP: f32 = 0.4;

/// 被动权限不足时的管理员图标脉冲状态。
#[derive(Default)]
pub struct AdminHintState {
    pulse_started: Option<Instant>,
    latched: HashSet<crate::application::operation::PassiveOrigin>,
}

impl AdminHintState {
    pub fn note(
        &mut self,
        origin: crate::application::operation::PassiveOrigin,
        now: Instant,
    ) -> bool {
        if !self.latched.insert(origin) {
            return false;
        }
        // A newly released source starts (or restarts) the pulse immediately; switching to
        // another view during an active pulse must not swallow that view's hint.
        self.pulse_started = Some(now);
        true
    }

    pub fn tick(&mut self, now: Instant) -> Option<f32> {
        let started = self.pulse_started?;
        let elapsed = now.saturating_duration_since(started);
        if elapsed >= ADMIN_PULSE_DURATION {
            self.pulse_started = None;
            return None;
        }
        let phase = elapsed.as_secs_f32() / ADMIN_PULSE_STEP;
        Some((phase * std::f32::consts::PI).sin().abs())
    }

    pub fn reset_latch(&mut self) {
        self.latched.clear();
    }
}

#[derive(Clone, Debug)]
pub enum ScanDumpSource {
    File(std::path::PathBuf),
    Process { pid: u32, base: u64, size: usize },
}

pub struct App {
    pub data: Data,
    pub icons: Icons,
    /// 按窗口收集的待显示 toast；各窗口渲染后自行消费，避免提示串到主窗口。
    pub(crate) pending_toasts: HashMap<Window, VecDeque<ToastMessage>>,
    /// 当前 `notify_toast` 的目标窗口：UI 渲染期间为正在渲染的窗口，后台轮询期间为结果来源窗口或主窗口。
    pub(crate) current_toast_window: Window,
    pub pending_dialog: Option<PendingDialog>,
    pub admin_hint: AdminHintState,
    pub(crate) active_invocation: Option<crate::application::operation::Invocation>,
    pub(crate) data_job_sources:
        HashMap<crate::services::background::DataJobKey, crate::application::operation::Invocation>,
    pub page_dialogs: HashMap<Window, crate::ui::windows::PageDialogSlot>,
    pub wallpapers: HashMap<&'static str, Arc<cpui::Wallpaper>>,
    pub next_dialog_id: u64,
    pub table_filter: HashMap<String, String>,
    pub table_filter_type: HashMap<String, usize>,
    pub table_filtered_count: HashMap<String, usize>,
    pub table_filter_headers: HashMap<String, Vec<(usize, String)>>,
    pub table_regex: HashMap<String, bool>,
    pub table_collapsed: HashMap<String, HashSet<String>>,
    pub table_sort: HashMap<String, Option<Sort>>,
    pub table_selected: HashMap<String, Option<usize>>,
    pub table_selected_key: HashMap<String, String>,
    pub table_row_selection_keys: HashMap<String, Vec<String>>,
    pub table_columns: HashMap<String, crate::domain::table_columns::TableColumnsConfig>,
    pub table_gutter: HashMap<String, bool>,
    pub table_scroll: HashMap<String, (f32, f32)>,
    /// Per-table stable row key and previous index kept at the same screen position.
    pub table_view_anchors: HashMap<String, (String, usize)>,

    pub frame: u64,
    ui_guard_log: Option<(u64, String, bool)>,
    pub next_win_id: u64,
    pub windows: HashMap<u64, WindowState>,

    pub page: usize,
    pub last_refreshed_page: Option<usize>,
    pub last_refreshed_kernel: Option<(String, String)>,
    pub last_refreshed_log: Option<usize>,
    pub k_hardware_text: String,
    pub k_hardware_loading: bool,
    pub(crate) k_hardware_loaded: bool,
    pub k_fs_dir: String,
    pub k_fs_path_text: String,
    pub k_fs_listed_dir: String,
    pub k_fs_open: HashSet<String>,
    pub k_fs_known: Vec<String>,
    pub k_fs_children_cache: HashMap<String, Vec<(String, String)>>,
    pub k_fs_has_children_cache: HashMap<String, bool>,
    pub k_reg_path: String,
    pub k_reg_path_text: String,
    pub reg_path_popup_open: bool,
    pub k_reg_open: HashSet<String>,
    pub k_reg_known: Vec<String>,
    pub k_reg_children_cache: HashMap<String, Vec<String>>,
    pub k_unlock_path: String,
    pub file_drop_hover: Option<crate::domain::drop_files::DropField>,
    pub pending_fs_copy: Option<String>,
    pub fs_path_popup_open: bool,
    pub pending_section_dump: Option<(String, u64)>,
    nav_back: VecDeque<NavLocation>,
    nav_forward: VecDeque<NavLocation>,
    nav_observed: Option<NavLocation>,
    pub console_open: bool,
    pub always_on_top: bool,
    pub invisible: bool,
    pub locating: bool,
    pub lang: u8,
    pub language_follows_system: bool,
    pub theme_mode: u8,
    pub console_input: String,
    pub console_output: Vec<String>,
    pub console_history: Vec<String>,
    pub console_hist_idx: Option<usize>,
    pub console_jobs: Vec<ConsoleJob>,
    pub console_pending_filters: Vec<ConsoleLineFilter>,
    pub quit_requested: bool,
    pub console_height: f32,
    pub console_window_id: Option<u64>,
    pub pending_console_export: Option<String>,

    // process
    pub proc_filter_type: usize,
    pub proc_filter: String,
    pub proc_history_open: bool,
    pub proc_regex: bool,
    pub proc_tree: bool,
    pub proc_exited: bool,
    pub proc_hide_system: bool,
    pub proc_brute_pid: bool,
    pub thread_hide_system_module: bool,
    pub thread_highlight_non_module: bool,
    pub thread_non_module_only: bool,
    pub handle_kind_filters: HashMap<String, Option<String>>,
    pub module_hide_system_module: bool,
    pub memory_hide_uncommitted: bool,
    pub memory_hide_non_exec: bool,
    pub memory_hide_non_module: bool,
    pub memory_hide_free: bool,
    pub table_hide_system_modules: HashMap<String, bool>,
    pub gui_global_hooks_only: bool,
    pub module_signature_overrides: HashMap<(u32, String), signature::SignatureResult>,
    pub module_signature_overrides_revision: u64,
    pub process_signature_overrides: HashMap<u32, (Option<u64>, signature::SignatureResult)>,
    pub filtered_prop_tables: HashMap<(u32, usize), FilteredPropTableCache>,
    pub pending_inject_pid: Option<u32>,
    pub pending_proc_export: Option<(String, Vec<String>, Vec<Vec<String>>)>,
    pub pending_proc_export_title: Option<String>,
    pub pending_proc_dump: Option<(u32, bool)>,
    pub pending_mod_search_refresh: bool,
    pub pending_driver_info_refresh: Option<(u64, bool)>,
    pub proc_cycle: usize,
    pub proc_sort: Option<Sort>,
    pub proc_selected: Option<usize>,
    pub proc_selected_id: Option<String>,
    pub proc_expanded: HashSet<String>,
    pub proc_expanded_revision: u64,
    pub proc_history: Vec<String>,
    pub processes_revision: u64,
    pub proc_view_cache: crate::services::cache::DerivedCache<ProcessViewKey, ProcessView>,
    pub proc_selected_info: Option<(u32, String)>,
    pub proc_scroll_pid: Option<u32>,
    /// Stable key and previous visible row index kept at the same screen position across updates.
    pub proc_view_anchor: Option<(String, usize)>,
    pub processes: Vec<ProcessNode>,
    pub proc_seen_parents: HashSet<String>,
    pub proc_lifecycle: ProcessLifecycle,
    pub proc_service: Option<ProcessService>,
    pub process_details_correlation: HashMap<(u32, ProcessDetailsScope), u64>,
    pub pending_process_refresh_correlation: Option<u64>,
    pub deferred_process_refresh: bool,
    pub metrics: Option<ProcessSnapshot>,
    pub status_summary: String,
    pub traffic_history: std::sync::Arc<std::sync::Mutex<crate::services::traffic::TrafficHistory>>,
    pub traffic_save_deadline: Option<Instant>,
    pub config_save_deadline: Option<Instant>,
    pub config_save_job: Option<
        crate::services::background::OneShot<Result<(), crate::application::error::AppError>>,
    >,
    pub config_save_dirty: bool,
    pub traffic_save_job: Option<
        crate::services::background::OneShot<Result<(), crate::application::error::AppError>>,
    >,
    pub traffic_save_dirty: bool,
    pub proc_details: HashMap<u32, ProcessDetails>,
    pub data_jobs: crate::services::background::DataTaskCenter,
    pub mem_symbol_cache: HashMap<(u32, u64), Vec<(u64, String)>>,
    pub handle_hide_unnamed: bool,
    pub pending_handle_dump: Option<Vec<u8>>,
    pub pending_memory_dump: Option<Vec<u8>>,
    pub pending_table_select: HashMap<String, String>,
    pub pending_table_scroll: HashMap<String, String>,
    pub offscreen_windows: HashMap<u64, (i32, i32)>,
    pub duplicated_handles: Vec<crate::windows::Handle>,
    pub inspector_details_pid: Option<u32>,
    pub inspector_details_tab: Option<usize>,

    // process inspector (bottom pane of process page)
    pub inspector_open: bool,
    pub inspector_tab: usize,
    pub last_property_tab: usize,
    pub network_auto_refresh: bool,
    pub network_refresh_due: Option<Instant>,
    pub inspector_sec_tab: usize,
    pub inspector_height: f32,

    // feature map search history
    pub map_history: Vec<String>,

    // kernel
    pub kernel_tab: usize,
    pub kernel_north: Vec<usize>,
    pub k_unloaded_source: usize,
    pub k_driver_file: String,
    pub k_service: String,
    pub k_inf: String,
    pub k_hwid: String,
    pub k_standard_driver_file: String,
    pub k_standard_driver_service: String,
    pub k_search_start: String,
    pub k_search_end: String,
    pub k_search_type: usize,
    pub k_search_query: String,
    pub k_search_wild: bool,
    pub k_search_case: bool,
    pub k_search_threads: String,
    pub k_search_running: bool,
    pub k_search_mode: usize,
    pub k_search_status: String,
    pub k_search_all: bool,
    pub k_search_pid_list: String,
    pub k_mem: MemRwState,
    pub k_mem_pool: [bool; 3],
    pub k_addr_pid: String,
    pub k_addr_input: String,
    pub k_addr_status: String,
    pub k_addr_summary: Option<crate::domain::process_details::DetailTable>,
    pub k_addr_job: Option<
        crate::services::background::OneShot<
            Result<
                crate::windows::kernel::address_translation::TranslationReport,
                crate::application::error::KernelError,
            >,
        >,
    >,
    pub k_ioctl_code: String,
    pub k_hosts_text: String,
    pub k_hosts_regex: bool,
    pub k_hosts_tab: usize,
    pub k_hosts_tabs: Vec<String>,
    pub k_hosts_loaded: Option<String>,
    pub k_hosts_read_job: Option<
        crate::services::background::OneShot<(
            String,
            Result<String, crate::application::error::AppError>,
        )>,
    >,
    pub k_hosts_loading_label: Option<String>,
    pub k_hosts_write_job: Option<
        crate::services::background::OneShot<
            Result<
                crate::application::hosts::HostsFileOutcome,
                crate::application::error::AppError,
            >,
        >,
    >,
    pub k_update_start: String,
    pub k_update_end: String,
    pub k_hv_tab: usize,
    pub k_hv_summary: String,
    pub k_defender_temp_disabled: bool,
    pub k_defender_policy_backup: bool,
    pub k_sym_repo: usize,
    pub k_sym_cn_mirror: bool,
    pub k_sym_official: bool,
    pub k_sym_path: String,
    pub k_debugger: usize,
    pub k_debugger_path: String,
    pub k_debugger_detected: bool,
    pub k_plugins_scan_key: String,
    pub k_plugins_job: Option<crate::services::background::OneShot<(String, Vec<Vec<String>>)>>,
    pub k_plugins_requested_key: Option<String>,
    pub k_debugger_detect_job:
        Option<crate::services::background::OneShot<(usize, Option<String>, bool)>>,
    pub startup_disabled: Vec<crate::windows::security::startup::DisabledStartup>,
    pub hijack_disabled: Vec<crate::windows::security::startup::DisabledHijack>,
    pub route_disabled: Vec<Vec<String>>,
    pub firewall_enabled: Option<bool>,
    pub startup_group_order: std::collections::HashMap<String, Vec<String>>,
    pub k_mon_running: [bool; 3],
    pub k_etw_cats: [bool; 4],
    pub k_cb_std: [bool; 7],
    pub k_cb_extra: [bool; 7],
    pub k_etw_rules: Vec<MonitorRule>,
    pub k_etw_event_extras: Vec<String>,
    pub etw_event_details: HashMap<String, crate::windows::kernel::etw_monitor::EtwMonitorEvent>,
    pub etw_detail_events: HashMap<String, crate::windows::kernel::etw_monitor::EtwMonitorEvent>,
    pub pending_etw_detail_refresh: Option<u64>,
    pub monitor_import_job: Option<(
        String,
        crate::services::background::OneShot<
            Result<Vec<Vec<String>>, crate::application::error::AppError>,
        >,
    )>,
    pub etw_event_seq: u64,
    pub k_cb_rules: Vec<MonitorRule>,
    pub k_int_rules: Vec<MonitorRule>,
    pub k_event_session: Option<crate::windows::kernel::kernel_monitor::KernelMonitorSession>,
    pub k_event_dropped: u64,
    pub k_event_coalesced: u64,
    pub etw_monitor: Option<crate::windows::kernel::etw_monitor::EtwMonitorSession>,
    pub k_net_stats: bool,
    pub port_filter_v4: bool,
    pub port_filter_v6: bool,
    pub port_filter_tcp_listen: bool,
    pub port_filter_tcp_conn: bool,
    pub port_filter_udp: bool,
    pub port_seen_keys: HashSet<String>,
    pub port_seen_initialized: bool,
    pub port_last_rows: HashMap<String, Vec<String>>,
    pub port_highlight_until: HashMap<String, (bool, Instant)>,
    pub port_closed_rows: Vec<(String, Vec<String>, Instant)>,
    pub port_base_rows: Vec<Vec<String>>,

    // coder
    pub coder_tab: usize,
    pub cp_format: usize,
    pub cp_width: usize,
    pub cp_radix: usize,
    pub cp_input: String,
    pub cp_codepage: String,
    pub cu_dos: String,
    pub cu_nt: String,
    pub cu_hr: String,
    pub cu_msg: String,
    pub mc_endian: usize,
    pub mc_size: usize,
    pub mc_pad: bool,
    pub mc_signed: bool,
    pub mc_opt: bool,
    pub mc_expr: String,
    pub const_tab: usize,
    pub const_nt_filter: String,
    pub const_nt_regex: bool,
    pub const_msg_filter: String,
    pub const_msg_regex: bool,
    pub const_nt_sel: Option<usize>,
    pub const_msg_sel: Option<usize>,
    pub const_nt_sort: Option<Sort>,
    pub const_msg_sort: Option<Sort>,
    pub const_access_mask: String,
    pub const_access_type: usize,
    pub const_access_view: String,
    pub alg_type: usize,
    pub alg_mode: usize,
    pub alg_input: String,
    pub alg_key: String,
    pub alg_output: String,
    pub asm_arch: usize,
    pub asm_endian: usize,
    pub asm_fmt: usize,
    pub asm_src: String,
    pub asm_dst: String,
    pub asm_error: String,
    pub asm_source_is_bytes: bool,

    // scanner
    pub scan_type: usize,
    pub scan_left: [usize; 4],
    pub scan_path: String,
    pub scan_loaded: bool,
    pub scan_strings_q: String,
    pub scan_strings_regex: bool,
    pub scan_rva_base: String,
    pub scan_rva_rebase: String,
    pub scan_rva_va: String,
    pub scan_rva_reva: String,
    pub scan_rva_rva: String,
    pub scan_rva_raw: String,
    pub scan_rva_revision: u64,
    pub scan_res_type: String,
    pub scan_res_rva: Option<u64>,
    pub scan_res_size: u64,
    pub scan_res_code_page: u64,
    pub scan_res_dump: String,
    pub scan_res_error: Option<String>,
    pub scan_res_selected_key: Option<(u64, usize, u64)>,
    pub scan_res_bytes: Vec<u8>,
    pub scan_res_preview_icon: Option<cpui::Bitmap>,
    pub scan_res_preview_text: Option<String>,
    pub scan_res_ico_bytes: Option<Vec<u8>>,
    pub pending_res_export: Option<Vec<u8>>,
    pub scan_res_key: Option<crate::windows::system::pe_resources::ResourceKey>,
    pub scan_res_preview_job: Option<crate::ui::pages::scanner::ScanResourcePreviewJob>,
    pub pending_scan: Option<String>,
    pub pending_scan_dump: Option<ScanDumpSource>,
    pub scan_dump_save_job: Option<
        crate::services::background::OneShot<
            Result<std::path::PathBuf, crate::application::error::AppError>,
        >,
    >,
    pub scan_dump_file_name: Option<String>,
    pub pending_upx_job: Option<(bool, PathBuf)>,
    pub upx_job: Option<
        crate::services::background::OneShot<
            Result<std::path::PathBuf, crate::application::error::AppError>,
        >,
    >,
    pub pe_detect_job: Option<
        crate::services::background::OneShot<
            Result<
                crate::services::pe_analysis::PeAnalysisReport,
                crate::application::error::AppError,
            >,
        >,
    >,
    pub signature_verify_job:
        Option<crate::services::background::OneShot<Vec<signature::SignatureBatchItem>>>,
    pub signature_verify_progress:
        Option<std::sync::Arc<crate::services::signature::SignatureBatchProgress>>,
    pub signature_verify_context: Option<SignatureVerifyContext>,
    pub signature_verify_single: Option<String>,
    /// 发起签名校验的窗口；结果 toast 回到该窗口，窗口已关闭时回退主窗口。
    pub signature_verify_window: Window,
    pub auto_signature_job:
        Option<crate::services::background::OneShot<Vec<signature::SignatureBatchItem>>>,
    pub auto_signature_context: Option<SignatureVerifyContext>,
    pub auto_signature_queue: VecDeque<PendingAutoSignatureVerify>,
    pub process_signature_seen_revision: u64,
    pub process_signature_requested: Option<u64>,
    pub process_signature_refresh_pending: bool,
    pub module_signature_due: HashSet<u32>,
    pub background_file_job: Option<BackgroundFileJob>,
    pub k_fs_tree_job:
        Option<crate::services::background::OneShot<crate::ui::pages::storage::FsTreeBuild>>,
    pub k_fs_right_job: Option<
        crate::services::background::OneShot<(
            String,
            Result<Vec<Vec<String>>, crate::application::error::AppError>,
            crate::application::operation::Invocation,
        )>,
    >,
    pub k_reg_tree_job:
        Option<crate::services::background::OneShot<crate::ui::pages::storage::RegTreeBuild>>,
    pub k_reg_values_job: Option<
        crate::services::background::OneShot<(
            String,
            Result<Vec<Vec<String>>, crate::application::error::AppError>,
            crate::application::operation::Invocation,
        )>,
    >,
    pub k_pending_job: Option<
        crate::services::background::OneShot<(
            Result<Vec<Vec<String>>, crate::application::error::AppError>,
            crate::application::operation::Invocation,
        )>,
    >,
    pub table_responses: HashMap<String, cpui::Response>,
    pub filter_responses: HashMap<String, cpui::Response>,
    pub filter_snapshots: HashMap<String, (usize, usize)>,
    pub page_filter_hosts: Vec<String>,
    pub filter_host_panels: HashMap<String, String>,
    pub page_filter_panels: Vec<String>,
    pub previous_filter_panels: HashMap<cpui::Window, Vec<String>>,
    pub current_filter_window: cpui::Window,
    pub active_filter_panel: Option<String>,
    pub filter_panel_context: Option<String>,
    pub pending_filter_table_focus: Option<(cpui::Window, String, u32, FilterSelectionReturn)>,
    pub filter_selection_before: HashMap<String, Option<String>>,
    pub selected_row_keys: HashMap<String, Option<String>>,
    pub filter_pass: u32,
    pub filter_redirect_this_pass: bool,
    pub pending_strings_collect: bool,
    pub scan_service: ScannerService,
    pub scan_image_base: u64,
    pub scan_size_of_headers: u64,
    pub scan_sections: Vec<crate::domain::scanner::ScanSection>,
    pub table_row_selection: HashMap<String, BTreeSet<usize>>,
    pub table_cell_selection: HashMap<String, BTreeSet<(usize, usize)>>,
    pub proc_selection_ids: BTreeSet<String>,
    pub import_all_rows: Vec<Vec<String>>,
    pub import_groups: Vec<(usize, usize)>,
    pub import_selected: Option<usize>,
    pub reloc_all_rows: Vec<Vec<String>>,
    pub reloc_groups: Vec<(usize, usize)>,
    pub reloc_selected: Option<usize>,

    // utilities
    pub util_tab: usize,
    pub util_log_tab: usize,
    pub collect_checked: Vec<Vec<bool>>,
    pub collect_expanded: Vec<bool>,
    pub collect_results: std::sync::Arc<Vec<Vec<String>>>,
    pub collect_results_row_class: Option<(u64, std::sync::Arc<serde_json::Value>)>,
    pub collect_history: std::sync::Arc<Vec<Vec<String>>>,
    pub collect_history_loaded: bool,
    pub collect_saved_path: Option<String>,
    pub collect_total: usize,
    pub collect_done: usize,
    pub collect_progress: Arc<Mutex<CollectProgress>>,
    pub collect_progress_revision: u64,
    pub collect_history_selected: Option<usize>,
    pub collect_outcome: Option<CollectOutcome>,
    pub collect_export_kind: Option<String>,
    pub collect_job: Option<crate::services::background::OneShot<CollectOutcome>>,

    // reverse
    pub rev_tab: usize,
    pub tool_filter: String,
    pub tool_history_open: bool,
    pub tool_filter_type: usize,
    pub tool_regex: bool,
    pub tool_date: String,
    pub tool_history: Vec<String>,
    pub tool_run_counts: HashMap<String, u32>,
    pub tool_task: Option<ActiveToolTask>,
    pub clean_task: Option<ActiveCleanTask>,
    pub clean_clusters: Vec<JunkCluster>,
    pub clean_custom: bool,
    pub clean_builtin: bool,
    pub clean_status: String,
    pub clean_rows: std::sync::Arc<Vec<Vec<String>>>,
    pub clean_sort: Option<Sort>,
    pub clean_selected: Option<usize>,
    pub clean_detail: String,
    pub rev_progress: f32,

    pub settings: SettingsState,
    pub(crate) settings_snapshot: Option<SettingsState>,
    pub offset_status_state: std::sync::Arc<
        std::sync::Mutex<crate::windows::kernel::offsets::status::OffsetStatusUiState>,
    >,
    pub baseline_job:
        Option<crate::services::background::OneShot<Result<String, String>>>,
    pub offset_update_job: Option<
        crate::services::background::OneShot<
            Result<
                crate::windows::kernel::offsets::builtin::SnapshotUpdateOutcome,
                String,
            >,
        >,
    >,
    pub offset_update_progress:
        std::sync::Arc<std::sync::Mutex<crate::windows::kernel::offsets::builtin::SnapshotUpdateProgress>>,
    pub offset_status_loaded: bool,
    pub mcp_service: crate::services::mcp::McpService,
    pub(crate) mcp_auto_attempted: bool,
    pub appearance_font_active: usize,
    pub window_opacity_applied: HashMap<isize, u8>,
    pub pending_start_hidden: bool,
    pub pending_hide_main: bool,
    pub hidden_mode_job: Option<
        crate::services::background::OneShot<
            Result<std::path::PathBuf, crate::application::error::AppError>,
        >,
    >,
    pub instance_guard: Option<crate::windows::system::instance::InstanceGuard>,
    pub pending_unlock_path: Option<String>,
    pub(crate) pending_unlock_window: Window,
    pub unlock_task: Option<UnlockTask>,
    pub(crate) unlock_task_window: Window,
    pub config_path: PathBuf,
    pub exporter: Exporter,
    pub pending_export: Option<(Vec<String>, Vec<Vec<String>>)>,

    // 窗口尺寸/位置持久化
    pub main_window_size: (f32, f32),
    pub main_window_pos: Option<(f32, f32)>,
    pub window_sizes: HashMap<String, WindowSizePreference>,
    pub last_child_window_pos: Option<(f32, f32)>,
    pub last_child_window_id: Option<u64>,
    pub child_window_positions: HashMap<u64, (f32, f32)>,
    pub pending_close_windows: Vec<u64>,
    pub window_save_deadline: Option<Instant>,

    // 日志 / 定位 / 权限切换
    pub log_cursor: u64,
    pub elevated: bool,
    pub kernel_mode: bool,
    pub pending_kernel_mode_entry: Option<bool>,
    pub startup_driver_checked: bool,
    pub kernel_exit_pending: bool,
    pub kernel_monitor_ticker: Option<Arc<AtomicBool>>,
    pub kernel_monitor_job: Option<
        crate::services::background::OneShot<
            crate::windows::kernel::driver_control::DriverConnectionState,
        >,
    >,
    pub kernel_monitor_last_state:
        Option<crate::windows::kernel::driver_control::DriverConnectionState>,
    pub kernel_monitor_next: Option<Instant>,
    pub pending_open_settings: bool,
    pub pending_open_offset_settings: bool,
    pub waker: Option<Waker>,
    wake_callback: Option<Wake>,
    pub locator: Option<Locator>,
    pub locate_ticker: Option<Arc<AtomicBool>>,
    pub window_flash: Option<WindowFlash>,
    pub window_flash_ticker: Option<Arc<AtomicBool>>,
    pub pending_locate: Option<(u32, Option<u64>)>,
    pub restart: Option<Restart>,
    pub restart_ticker: Option<Arc<AtomicBool>>,
    pub restart_skip_save: bool,
}

fn port_row_key(row: &[String]) -> String {
    format!(
        "{}|{}|{}|{}",
        row.first().map(String::as_str).unwrap_or(""),
        row.get(1).map(String::as_str).unwrap_or(""),
        row.get(2).map(String::as_str).unwrap_or(""),
        row.get(8).map(String::as_str).unwrap_or(""),
    )
}

fn find_proc_path(
    nodes: &[ProcessNode],
    pid: u32,
    create_time: Option<u64>,
    ancestors: &mut Vec<String>,
) -> Option<(String, Vec<String>)> {
    for node in nodes {
        let pid_matches = node.pid.parse::<u32>().ok() == Some(pid);
        let time_matches = create_time.is_none_or(|time| node.create_time == Some(time));
        if pid_matches && time_matches {
            return Some((node.name.clone(), ancestors.clone()));
        }
        ancestors.push(node.id());
        if let Some(found) = find_proc_path(&node.children, pid, create_time, ancestors) {
            return Some(found);
        }
        ancestors.pop();
    }
    None
}

fn toast_char_units(ch: char) -> usize {
    if ch.is_ascii() { 1 } else { 2 }
}

fn wrap_toast_text(text: &str, max_units: usize) -> String {
    let mut output = String::new();
    for (line_index, paragraph) in text.split('\n').enumerate() {
        if line_index > 0 {
            output.push('\n');
        }
        let mut current = String::new();
        let mut units = 0usize;
        let mut last_break: Option<(usize, usize)> = None;
        for ch in paragraph.chars() {
            let width = toast_char_units(ch);
            if units + width > max_units && !current.is_empty() {
                if let Some((at, _)) = last_break {
                    let tail = current.split_off(at);
                    let head = current.trim_end();
                    output.push_str(head);
                    output.push('\n');
                    current = tail.trim_start().to_owned();
                    units = current.chars().map(toast_char_units).sum();
                } else {
                    output.push_str(&current);
                    output.push('\n');
                    current.clear();
                    units = 0;
                }
                last_break = None;
            }
            current.push(ch);
            units += width;
            if matches!(
                ch,
                ' ' | '\t'
                    | ':'
                    | '：'
                    | ','
                    | '，'
                    | ';'
                    | '；'
                    | '/'
                    | '\\'
                    | '|'
                    | '-'
                    | ')'
                    | '）'
            ) {
                last_break = Some((current.len(), units));
            }
        }
        output.push_str(&current);
    }
    output
}

fn truncate_toast_units(text: &str, max_units: usize) -> String {
    let mut output = String::new();
    let mut units = 0usize;
    let mut truncated = false;
    for ch in text.chars() {
        let width = toast_char_units(ch);
        if units + width > max_units.saturating_sub(1) {
            truncated = true;
            break;
        }
        output.push(ch);
        units += width;
    }
    if truncated {
        output.push('…');
    }
    output
}

fn toast_display(text: &str) -> (String, Option<String>) {
    let wrapped = wrap_toast_text(text, 40);
    let lines: Vec<&str> = wrapped
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    let Some((first, rest)) = lines.split_first() else {
        return (String::new(), None);
    };
    let title = truncate_toast_units(first, 40);
    if rest.is_empty() {
        (title, None)
    } else {
        let description = truncate_toast_units(&rest.join(" "), 42);
        (title, Some(description))
    }
}

fn format_status(snapshot: &ProcessSnapshot) -> String {
    let percent = |value: Option<f64>| {
        value
            .map(|value| format!("{value:.2}%"))
            .unwrap_or_else(|| "-".into())
    };
    let rate = |value: Option<f64>| value.map(format_rate).unwrap_or_else(|| "-".into());
    format!(
        "{}:{} | {}:{} | {} ↑{} ↓{} | {}:{}",
        t!("cpu"),
        percent(snapshot.cpu),
        t!("memory"),
        percent(snapshot.memory),
        t!("tcp_traffic"),
        rate(snapshot.upload),
        rate(snapshot.download),
        t!("processes"),
        snapshot.count
    )
}

fn row_classes_json(classes: &[Option<&str>]) -> Option<serde_json::Value> {
    let mut map = serde_json::Map::new();
    for (index, class) in classes.iter().enumerate() {
        if let Some(class) = class {
            map.insert(
                index.to_string(),
                serde_json::Value::String((*class).to_owned()),
            );
        }
    }
    (!map.is_empty()).then_some(serde_json::Value::Object(map))
}

fn decorate_tree_node_icons(
    icons: &mut Icons,
    nodes: &mut [crate::data::TreeNode],
    namespace: &str,
    path_col: usize,
    cache: &mut HashMap<String, Option<String>>,
    next_id: &mut usize,
) {
    for node in nodes.iter_mut() {
        if let Some(children) = node.children.as_mut() {
            decorate_tree_node_icons(icons, children, namespace, path_col, cache, next_id);
            continue;
        }
        let raw = node
            .cells
            .get(path_col)
            .map(String::as_str)
            .unwrap_or("")
            .trim();
        let row_red =
            crate::ui::controls::table::row_class_has(node.row_class.as_deref(), "row-red");
        if raw.is_empty()
            || raw.starts_with("HKEY_")
            || raw.starts_with("HKLM\\")
            || raw.starts_with("HKCU\\")
        {
            if row_red {
                node.icon = Some("../assets/icons/kernel/error.png".into());
            }
            continue;
        }
        let target = crate::windows::security::startup::executable_target(raw);
        if target.is_empty() {
            if row_red {
                node.icon = Some("../assets/icons/kernel/error.png".into());
            }
            continue;
        }
        if !std::path::Path::new(&target).is_file() {
            node.icon = Some("../assets/icons/kernel/error.png".into());
            continue;
        }
        let lower = target.to_ascii_lowercase();
        if !cache.contains_key(&lower) {
            let key = format!("{namespace}-tree-icon-{}", *next_id);
            *next_id += 1;
            let ok = icons.set_external(&key, icon_for_path(&target));
            cache.insert(lower.clone(), ok.then_some(key));
        }
        if let Some(Some(key)) = cache.get(&lower) {
            node.icon = Some(key.clone());
        } else {
            node.icon = Some("../assets/icons/kernel/file.png".into());
        }
    }
}

fn scan_nodes_to_tree(nodes: &[crate::domain::scanner::ScanNode]) -> Vec<crate::data::TreeNode> {
    nodes
        .iter()
        .map(|node| crate::data::TreeNode {
            cells: node.cells.clone(),
            children: if node.children.is_empty() {
                None
            } else {
                Some(scan_nodes_to_tree(&node.children))
            },
            row_class: node.row_class.clone(),
            check: None,
            resource: node.resource.clone(),
            ..Default::default()
        })
        .collect()
}

fn process_icon_for_pid(
    nodes: &[crate::domain::process::ProcessNode],
    pid: u32,
) -> Option<cpui::Bitmap> {
    for node in nodes {
        if node.pid.parse::<u32>().ok() == Some(pid) {
            return node.icon.clone();
        }
        if let Some(icon) = process_icon_for_pid(&node.children, pid) {
            return Some(icon);
        }
    }
    None
}

#[cfg(test)]
mod admin_hint_tests {
    use super::*;
    use crate::application::operation::PassiveOrigin;

    #[test]
    fn admin_hint_restarts_on_new_source_without_cooldown() {
        let t0 = Instant::now();
        let mut hint = AdminHintState::default();
        let page0 = PassiveOrigin::PageEnter { page: 0 };
        let tab = PassiveOrigin::KernelTab {
            west: "network".to_owned(),
            north: "port".to_owned(),
        };
        assert!(hint.note(page0.clone(), t0));
        assert!(!hint.note(page0.clone(), t0 + Duration::from_millis(200)));
        assert!(
            hint.tick(t0 + Duration::from_millis(200))
                .is_some_and(|value| value > 0.0)
        );
        // A different source while the pulse is active restarts it immediately.
        assert!(hint.note(tab.clone(), t0 + Duration::from_millis(300)));
        assert!(hint.tick(t0 + Duration::from_millis(1499)).is_some());
        assert!(hint.tick(t0 + Duration::from_millis(1500)).is_none());
        assert!(!hint.note(tab.clone(), t0 + Duration::from_millis(1600)));
        // Once released by navigation, the same source can pulse again with no cooldown.
        hint.reset_latch();
        assert!(hint.note(tab, t0 + Duration::from_millis(1500)));
        assert!(hint.tick(t0 + Duration::from_millis(1500)).is_some());
    }
}
