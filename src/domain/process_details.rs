/// 进程属性窗口与进程页检查器使用的只读详情数据。
/// 数据由 `windows::process_details` 通过 Windows API 采集，这里只保留纯数据结构。
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::domain::common::sort_compare;

#[derive(Clone, Debug, Default)]
pub struct DetailTable {
    pub columns: Vec<(String, f32)>,
    pub rows: Vec<Vec<String>>,
    /// 每一行的树深度（0 为根节点，>0 为子节点），与 `rows` 等长。
    pub depths: Vec<usize>,
    /// 每一行的语义样式类，例如 `row-struct`、`row-yellow`。
    pub row_classes: Vec<Option<String>>,
    pub cell_classes: Vec<Vec<Option<String>>>,
    pub mono_cols: Vec<usize>,
    /// 每行对应的稳定键（可选），用于排序/过滤后仍定位原始记录。
    pub row_keys: Vec<String>,
    /// 在指定列文字前渲染每行图标（图标键对应 `Icons` 缓存中的键）。
    pub icon_col: Option<usize>,
    /// 每行图标键映射，格式与 `TableDef::row_icons` 一致（索引 -> 图标键）。
    pub row_icons: serde_json::Value,
    /// 是否渲染斑马纹（隔行浅色背景）。
    pub striped: bool,
}

impl DetailTable {
    pub fn new(columns: &[(&str, f32)], mono_cols: &[usize]) -> Self {
        Self {
            columns: columns
                .iter()
                .map(|(name, width)| ((*name).to_owned(), *width))
                .collect(),
            rows: Vec::new(),
            depths: Vec::new(),
            row_classes: Vec::new(),
            cell_classes: Vec::new(),
            mono_cols: mono_cols.to_vec(),
            row_keys: Vec::new(),
            icon_col: None,
            row_icons: serde_json::Value::Null,
            striped: false,
        }
    }

    pub fn push(&mut self, row: Vec<String>) {
        self.push_row(0, row, None);
    }

    pub fn push_row(&mut self, depth: usize, row: Vec<String>, row_class: Option<&str>) {
        self.rows.push(row);
        self.depths.push(depth);
        self.row_classes.push(row_class.map(str::to_owned));
        self.cell_classes.push(Vec::new());
    }

    pub fn set_cell_class(&mut self, row: usize, col: usize, class: Option<&str>) {
        self.cell_classes.resize_with(self.rows.len(), Vec::new);
        if let Some(classes) = self.cell_classes.get_mut(row) {
            if classes.len() <= col {
                classes.resize(col + 1, None);
            }
            classes[col] = class.map(str::to_owned);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Retains rows by predicate while keeping every parallel row array aligned.
    pub fn retain_rows(&mut self, mut keep: impl FnMut(usize, &[String]) -> bool) {
        let had_keys = !self.row_keys.is_empty();
        let mut rows = Vec::new();
        let mut row_classes = Vec::new();
        let mut cell_classes = Vec::new();
        let mut depths = Vec::new();
        let mut row_keys = Vec::new();
        for (index, row) in self.rows.iter().enumerate() {
            if !keep(index, row) {
                continue;
            }
            rows.push(row.clone());
            row_classes.push(self.row_classes.get(index).cloned().flatten());
            cell_classes.push(self.cell_classes.get(index).cloned().unwrap_or_default());
            depths.push(self.depths.get(index).copied().unwrap_or(0));
            if had_keys {
                row_keys.push(
                    self.row_keys
                        .get(index)
                        .cloned()
                        .unwrap_or_else(|| index.to_string()),
                );
            }
        }
        self.rows = rows;
        self.row_classes = row_classes;
        self.cell_classes = cell_classes;
        self.depths = depths;
        self.row_keys = row_keys;
    }
}

#[derive(Clone, Debug, Default)]
pub struct ThreadDetails {
    pub tid: u32,
    pub basic: DetailTable,
    pub teb: DetailTable,
    pub ethread: DetailTable,
    pub stack: DetailTable,
    pub stack_symbols_auto_attempted: bool,
}

impl ThreadDetails {
    pub fn table_for_tab(&self, tab: usize) -> &DetailTable {
        match tab {
            0 => &self.basic,
            1 => &self.teb,
            2 => &self.ethread,
            _ => &self.stack,
        }
    }
}

#[derive(Clone, Debug)]
pub struct HandleInfo {
    pub kind: String,
    pub name: String,
    /// False when the backend could not resolve object names at all (for example
    /// kernel-mode handle enumeration), so an empty name does not mean "unnamed".
    pub name_known: bool,
    pub handle: u64,
    pub access: u32,
    pub object: u64,
}

#[derive(Clone, Debug)]
pub struct MemoryInfo {
    pub address: u64,
    pub size: u64,
    pub base: u64,
    pub protect: u32,
    pub state: String,
    pub kind: String,
    pub area: String,
    pub module: String,
}

pub fn memory_row_visible(
    record: Option<&MemoryInfo>,
    hide_uncommitted: bool,
    hide_non_exec: bool,
    hide_non_module: bool,
    hide_free: bool,
    hide_system_modules: bool,
) -> bool {
    let Some(record) = record else {
        return true;
    };
    if hide_uncommitted && record.state != "MEM_COMMIT" {
        return false;
    }
    if hide_free && record.state == "MEM_FREE" {
        return false;
    }
    if hide_non_exec && record.protect & 0xF0 == 0 {
        return false;
    }
    if hide_non_module && record.kind != "MEM_IMAGE" {
        return false;
    }
    if hide_system_modules {
        let module = record.module.trim().replace('/', "\\").to_ascii_lowercase();
        if module.starts_with("c:\\windows\\") {
            return false;
        }
    }
    true
}
pub fn is_private_executable(record: &MemoryInfo) -> bool {
    record.state == "MEM_COMMIT" && record.kind == "MEM_PRIVATE" && record.protect & 0xF0 != 0
}

pub fn thread_is_system(row: &[String]) -> bool {
    let path = row
        .get(THREAD_COL_PATH)
        .map(|value| value.trim().replace('/', "\\").to_ascii_lowercase())
        .unwrap_or_default();
    let company = row
        .get(THREAD_COL_COMPANY)
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    path.starts_with("c:\\windows\\") || company.contains("microsoft")
}

pub fn thread_row_visible(
    row: &[String],
    row_class: Option<&str>,
    hide_system: bool,
    only_non_module: bool,
) -> bool {
    if hide_system && thread_is_system(row) {
        return false;
    }
    if only_non_module
        && !row_class.is_some_and(|class| {
            class
                .split_whitespace()
                .any(|token| token == "row-non-module")
        })
    {
        return false;
    }
    true
}

pub fn handle_row_visible(
    record: Option<&HandleInfo>,
    hide_unnamed: bool,
    kind: Option<&str>,
) -> bool {
    let Some(record) = record else {
        return true;
    };
    if hide_unnamed && record.name_known && record.name.trim().is_empty() {
        return false;
    }
    kind.is_none_or(|kind| record.kind == kind)
}
#[derive(Clone, Debug)]
pub struct Tcp4Connection {
    pub local_addr: u32,
    pub local_port: u32,
    pub remote_addr: u32,
    pub remote_port: u32,
}

#[derive(Clone, Debug)]
pub struct NetworkInfo {
    pub path: String,
    pub tcp4: Option<Tcp4Connection>,
}

/// 网络连接高亮持续时长（新增标绿、消失标红）。
pub const NETWORK_HIGHLIGHT_DURATION: Duration = Duration::from_secs(1);
/// 网络表中“进程路径”列索引。
pub const NETWORK_PATH_COLUMN: usize = 9;

pub fn network_icon_key(pid: u32) -> String {
    format!("network-icon-{pid}")
}

#[derive(Clone, Debug)]
enum NetworkPhase {
    Active { new_until: Option<Instant> },
    Exited { remove_at: Instant },
}

#[derive(Clone, Debug)]
struct NetworkEntry {
    key: String,
    row: Vec<String>,
    record: NetworkInfo,
    phase: NetworkPhase,
}

/// 网络连接列表的生命周期：首次快照只建基线，后续新增行标绿 1 秒，
/// 消失行保留标红 1 秒后移除。
#[derive(Clone, Debug, Default)]
pub struct NetworkLifecycle {
    baseline_done: bool,
    entries: Vec<NetworkEntry>,
}

fn network_row_key(row: &[String]) -> String {
    let field = |index: usize| row.get(index).map(String::as_str).unwrap_or("");
    format!(
        "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
        field(0),
        field(1),
        field(2),
        field(3),
        field(8),
        field(9)
    )
}

fn compare_network_rows(left: &[String], right: &[String]) -> Ordering {
    for column in [0usize, 1, 2, 3, 8, 9] {
        let a = left.get(column).map(String::as_str).unwrap_or("");
        let b = right.get(column).map(String::as_str).unwrap_or("");
        let ordering = sort_compare(a, b, 1);
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    Ordering::Equal
}

impl NetworkLifecycle {
    /// 用新一轮网络快照更新生命周期，返回带高亮样式和保留行的展示表。
    pub fn observe(
        &mut self,
        template: &DetailTable,
        records: &[NetworkInfo],
        now: Instant,
    ) -> (DetailTable, Vec<NetworkInfo>) {
        self.tick(now);
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut current: Vec<(String, Vec<String>, NetworkInfo)> = Vec::new();
        for (row, record) in template.rows.iter().zip(records.iter()) {
            let base = network_row_key(row);
            let count = counts.entry(base.clone()).or_insert(0);
            let key = format!("{base}#{count}");
            *count += 1;
            current.push((key, row.clone(), record.clone()));
        }
        if !self.baseline_done {
            self.baseline_done = true;
            self.entries = current
                .into_iter()
                .map(|(key, row, record)| NetworkEntry {
                    key,
                    row,
                    record,
                    phase: NetworkPhase::Active { new_until: None },
                })
                .collect();
            return self.compose(template, now);
        }
        let mut present: HashMap<String, (Vec<String>, NetworkInfo)> = current
            .into_iter()
            .map(|(key, row, record)| (key, (row, record)))
            .collect();
        for entry in &mut self.entries {
            if let Some((row, record)) = present.remove(&entry.key) {
                entry.row = row;
                entry.record = record;
                if matches!(entry.phase, NetworkPhase::Exited { .. }) {
                    entry.phase = NetworkPhase::Active {
                        new_until: Some(now + NETWORK_HIGHLIGHT_DURATION),
                    };
                }
            } else if matches!(entry.phase, NetworkPhase::Active { .. }) {
                entry.phase = NetworkPhase::Exited {
                    remove_at: now + NETWORK_HIGHLIGHT_DURATION,
                };
            }
        }
        for (key, (row, record)) in present {
            self.entries.push(NetworkEntry {
                key,
                row,
                record,
                phase: NetworkPhase::Active {
                    new_until: Some(now + NETWORK_HIGHLIGHT_DURATION),
                },
            });
        }
        self.compose(template, now)
    }

    /// 清理到期的高亮和消失行；返回状态是否发生变化。
    pub fn tick(&mut self, now: Instant) -> bool {
        let mut changed = false;
        self.entries.retain_mut(|entry| match &mut entry.phase {
            NetworkPhase::Active { new_until } => {
                if new_until.is_some_and(|until| until <= now) {
                    *new_until = None;
                    changed = true;
                }
                true
            }
            NetworkPhase::Exited { remove_at } => {
                if *remove_at <= now {
                    changed = true;
                    false
                } else {
                    true
                }
            }
        });
        changed
    }

    fn compose(&self, template: &DetailTable, now: Instant) -> (DetailTable, Vec<NetworkInfo>) {
        let mut order: Vec<&NetworkEntry> = self.entries.iter().collect();
        order.sort_by(|a, b| compare_network_rows(&a.row, &b.row).then_with(|| a.key.cmp(&b.key)));
        let mut table = template.clone();
        table.rows = Vec::with_capacity(order.len());
        table.depths = vec![0; order.len()];
        table.row_classes = Vec::with_capacity(order.len());
        table.cell_classes = Vec::with_capacity(order.len());
        table.row_keys = Vec::with_capacity(order.len());
        let mut records = Vec::with_capacity(order.len());
        for (index, entry) in order.into_iter().enumerate() {
            table.rows.push(entry.row.clone());
            let class = match entry.phase {
                NetworkPhase::Exited { .. } => Some("row-red".to_owned()),
                NetworkPhase::Active { new_until }
                    if new_until.is_some_and(|until| until > now) =>
                {
                    Some("row-new".to_owned())
                }
                NetworkPhase::Active { .. } => None,
            };
            table.row_classes.push(class);
            table.cell_classes.push(Vec::new());
            table.row_keys.push(index.to_string());
            records.push(entry.record.clone());
        }
        (table, records)
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.entries
            .iter()
            .filter_map(|entry| match entry.phase {
                NetworkPhase::Active { new_until } => new_until,
                NetworkPhase::Exited { remove_at } => Some(remove_at),
            })
            .min()
    }
}

#[derive(Clone, Debug)]
pub struct WindowInfo {
    pub hwnd: u64,
    pub pid: u32,
    pub title: String,
    pub class: String,
    pub wndproc: u64,
    pub path: String,
    pub style: u32,
    pub exstyle: u32,
}

#[derive(Clone, Debug)]
pub struct CallbackInfo {
    pub name: String,
    pub address: u64,
    pub path: String,
    pub module_base: u64,
    pub module_size: u64,
}

#[derive(Clone, Debug)]
pub struct MemScanInfo {
    pub address: u64,
    #[cfg_attr(not(test), allow(dead_code))]
    pub origin: u8,
    #[cfg_attr(not(test), allow(dead_code))]
    pub hooked: u8,
}

/// 进程属性数据组：用于“最小刷新原则”按采集批次只刷新相关数据。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct ProcessDetailsScope(u32);

impl ProcessDetailsScope {
    pub const BASIC: Self = Self(1 << 0);
    pub const MODULES: Self = Self(1 << 1);
    pub const THREADS: Self = Self(1 << 2);
    pub const SECURITY: Self = Self(1 << 3);
    pub const ENV: Self = Self(1 << 4);
    pub const WINDOWS: Self = Self(1 << 5);
    pub const KCB: Self = Self(1 << 6);
    pub const PEB: Self = Self(1 << 7);
    pub const PROTECTION: Self = Self(1 << 8);
    pub const NETWORK: Self = Self(1 << 9);
    /// 基础详情查询的全部数据组（句柄/内存/内存扫描由各自独立任务负责）。
    pub const ALL: Self = Self((1 << 10) - 1);

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl std::ops::BitOr for ProcessDetailsScope {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for ProcessDetailsScope {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProcessDetails {
    pub pid: u32,
    pub name: String,
    pub path: String,
    pub command_line: String,
    pub current_dir: String,
    pub file_version: String,
    pub product_version: String,
    pub company: String,
    pub description: String,
    pub start_time: String,
    pub parent_display: String,
    pub image_bits: String,
    pub compile_time: String,
    pub service: String,
    pub security_user: String,
    pub security_sid: String,
    pub security_session: String,
    pub security_integrity: String,
    pub security_app_container: String,
    pub security_elevation_type: String,
    pub security_linked_token: String,
    pub basic: Arc<DetailTable>,
    pub threads: Arc<DetailTable>,
    pub modules: Arc<DetailTable>,
    pub handles: Arc<DetailTable>,
    pub handle_records: Vec<HandleInfo>,
    pub handles_loaded: bool,
    pub memory: Arc<DetailTable>,
    pub memory_records: Vec<MemoryInfo>,
    pub memory_loaded: bool,
    pub network: Arc<DetailTable>,
    pub network_records: Vec<NetworkInfo>,
    pub network_lifecycle: NetworkLifecycle,
    pub windows: Arc<DetailTable>,
    pub window_records: Vec<WindowInfo>,
    pub groups: Arc<DetailTable>,
    pub privileges: Arc<DetailTable>,
    pub claims: Arc<DetailTable>,
    pub env: Arc<DetailTable>,
    pub kcb: Arc<DetailTable>,
    pub kcb_records: Vec<CallbackInfo>,
    pub kcb_symbols_auto_attempted: bool,
    pub peb: Arc<DetailTable>,
    pub memscan: Arc<DetailTable>,
    pub memscan_records: Vec<MemScanInfo>,
    pub memscan_loaded: bool,
    pub process_protection: Option<u8>,
    pub eprocess: Arc<DetailTable>,
    pub base_loaded: bool,
    pub cancelled: bool,
    pub loaded_scopes: ProcessDetailsScope,
    pub thread_details: Vec<ThreadDetails>,
}

impl ProcessDetails {
    /// 只覆盖 `scope` 对应的数据组，其余数据保持原样。
    pub fn merge_scoped(&mut self, incoming: ProcessDetails, scope: ProcessDetailsScope) {
        if scope.contains(ProcessDetailsScope::BASIC) {
            self.name = incoming.name;
            self.path = incoming.path;
            self.command_line = incoming.command_line;
            self.current_dir = incoming.current_dir;
            self.file_version = incoming.file_version;
            self.product_version = incoming.product_version;
            self.company = incoming.company;
            self.description = incoming.description;
            self.start_time = incoming.start_time;
            self.parent_display = incoming.parent_display;
            self.image_bits = incoming.image_bits;
            self.compile_time = incoming.compile_time;
            self.service = incoming.service;
            self.basic = incoming.basic;
        }
        if scope.intersects(ProcessDetailsScope::BASIC | ProcessDetailsScope::SECURITY) {
            self.security_user = incoming.security_user;
            self.security_sid = incoming.security_sid;
            self.security_session = incoming.security_session;
            self.security_integrity = incoming.security_integrity;
            self.security_app_container = incoming.security_app_container;
            self.security_elevation_type = incoming.security_elevation_type;
            self.security_linked_token = incoming.security_linked_token;
            self.groups = incoming.groups;
            self.privileges = incoming.privileges;
            self.claims = incoming.claims;
        }
        if scope.contains(ProcessDetailsScope::MODULES) {
            self.modules = incoming.modules;
        }
        if scope.contains(ProcessDetailsScope::THREADS) {
            self.threads = incoming.threads;
            self.thread_details = incoming.thread_details;
        }
        if scope.contains(ProcessDetailsScope::ENV) {
            self.env = incoming.env;
        }
        if scope.contains(ProcessDetailsScope::WINDOWS) {
            self.windows = incoming.windows;
            self.window_records = incoming.window_records;
        }
        if scope.contains(ProcessDetailsScope::KCB) {
            self.kcb = incoming.kcb;
            self.kcb_records = incoming.kcb_records;
            self.kcb_symbols_auto_attempted = incoming.kcb_symbols_auto_attempted;
        }
        if scope.contains(ProcessDetailsScope::PEB) {
            self.peb = incoming.peb;
        }
        if scope.contains(ProcessDetailsScope::PROTECTION) {
            self.process_protection = incoming.process_protection;
            self.eprocess = incoming.eprocess;
        }
        if scope.contains(ProcessDetailsScope::NETWORK) {
            let table = incoming.network.as_ref().clone();
            self.apply_network(table, incoming.network_records, Instant::now());
        }
        self.loaded_scopes |= scope;
        self.base_loaded = true;
    }

    pub fn has_loaded_scope(&self, scope: ProcessDetailsScope) -> bool {
        self.loaded_scopes.contains(scope)
    }

    /// 应用一轮新的网络快照，计算新增/消失高亮并保留消失行 1 秒。
    pub fn apply_network(&mut self, table: DetailTable, records: Vec<NetworkInfo>, now: Instant) {
        let (mut table, records) = self.network_lifecycle.observe(&table, &records, now);
        self.decorate_network_icon(&mut table);
        self.network = Arc::new(table);
        self.network_records = records;
    }

    /// 将 `query_scoped` 刚写入的原始网络表纳入生命周期（首次建立基线）。
    pub fn observe_network(&mut self, now: Instant) {
        let table = self.network.as_ref().clone();
        let records = std::mem::take(&mut self.network_records);
        self.apply_network(table, records, now);
    }

    /// 推进网络高亮计时，到期后刷新展示表；返回展示表是否发生变化。
    pub fn tick_network(&mut self, now: Instant) -> bool {
        if !self.network_lifecycle.tick(now) {
            return false;
        }
        let template = self.network.as_ref().clone();
        let (mut table, records) = self.network_lifecycle.compose(&template, now);
        self.decorate_network_icon(&mut table);
        self.network = Arc::new(table);
        self.network_records = records;
        true
    }

    pub fn next_network_deadline(&self) -> Option<Instant> {
        self.network_lifecycle.next_deadline()
    }

    fn decorate_network_icon(&self, table: &mut DetailTable) {
        table.icon_col = Some(NETWORK_PATH_COLUMN);
        let key = network_icon_key(self.pid);
        let mut icons = serde_json::Map::new();
        for index in 0..table.rows.len() {
            icons.insert(index.to_string(), serde_json::Value::String(key.clone()));
        }
        table.row_icons = serde_json::Value::Object(icons);
    }

    pub fn table_for_tab_arc(&self, tab: usize, sec_tab: usize) -> Arc<DetailTable> {
        match tab {
            0 => Arc::clone(&self.basic),
            1 => Arc::clone(&self.threads),
            2 => Arc::clone(&self.modules),
            3 => Arc::clone(&self.handles),
            4 => Arc::clone(&self.memory),
            5 => Arc::clone(&self.network),
            6 => Arc::clone(&self.windows),
            7 => {
                if sec_tab == 0 {
                    Arc::clone(&self.groups)
                } else {
                    Arc::clone(&self.privileges)
                }
            }
            8 => Arc::clone(&self.env),
            9 => Arc::clone(&self.kcb),
            10 => Arc::clone(&self.peb),
            11 => Arc::clone(&self.memscan),
            12 => Arc::clone(&self.eprocess),
            _ => Arc::clone(&self.basic),
        }
    }

    pub fn empty(pid: u32) -> Self {
        Self {
            pid,
            name: String::new(),
            path: String::new(),
            command_line: String::new(),
            current_dir: String::new(),
            file_version: String::new(),
            product_version: String::new(),
            company: String::new(),
            description: String::new(),
            start_time: String::new(),
            parent_display: String::new(),
            image_bits: String::new(),
            compile_time: String::new(),
            service: String::new(),
            security_user: String::new(),
            security_sid: String::new(),
            security_session: String::new(),
            security_integrity: String::new(),
            security_app_container: String::new(),
            security_elevation_type: String::new(),
            security_linked_token: String::new(),
            basic: Arc::new(basic_table()),
            threads: Arc::new(threads_table()),
            modules: Arc::new(modules_table()),
            handles: Arc::new(handles_table()),
            handle_records: Vec::new(),
            handles_loaded: false,
            memory: Arc::new(memory_table()),
            memory_records: Vec::new(),
            memory_loaded: false,
            network: Arc::new(network_table()),
            network_records: Vec::new(),
            network_lifecycle: NetworkLifecycle::default(),
            windows: Arc::new(windows_table()),
            window_records: Vec::new(),
            groups: Arc::new(groups_table()),
            privileges: Arc::new(privileges_table()),
            claims: Arc::new(claims_table()),
            env: Arc::new(env_table()),
            kcb: Arc::new(kcb_table()),
            kcb_records: Vec::new(),
            kcb_symbols_auto_attempted: false,
            peb: Arc::new(peb_table()),
            memscan: Arc::new(memscan_table()),
            memscan_records: Vec::new(),
            memscan_loaded: false,
            process_protection: None,
            eprocess: Arc::new(eprocess_table()),
            base_loaded: false,
            cancelled: false,
            loaded_scopes: ProcessDetailsScope::default(),
            thread_details: Vec::new(),
        }
    }
}

pub fn basic_table() -> DetailTable {
    DetailTable::new(&[("名称", 170.0), ("值", 520.0)], &[])
}

pub const THREAD_COL_TID: usize = 1;
pub const THREAD_COL_ADDRESS: usize = 5;
pub const THREAD_COL_PATH: usize = 6;
pub const THREAD_COL_COMPANY: usize = 7;
pub const THREAD_COL_ENTRY_REGION: usize = 9;

pub fn threads_table() -> DetailTable {
    DetailTable::new(
        &[
            ("线程对象", 150.0),
            ("线程ID", 70.0),
            ("优先级", 60.0),
            ("切换次数", 90.0),
            ("状态", 170.0),
            ("地址", 150.0),
            ("路径", 300.0),
            ("公司", 140.0),
            ("描述", 220.0),
            ("入口区域", 220.0),
        ],
        &[0, 1, 5],
    )
}

pub const MODULE_COL_INDEX: usize = 0;
pub const MODULE_COL_NAME: usize = 1;
pub const MODULE_COL_BASE: usize = 2;
pub const MODULE_COL_SIZE: usize = 3;
pub const MODULE_COL_PATH: usize = 4;
pub const MODULE_COL_DESCRIPTION: usize = 5;
pub const MODULE_COL_VERSION: usize = 6;
pub const MODULE_COL_COMPANY: usize = 7;
pub const MODULE_COL_SIGNATURE_STATUS: usize = 8;
pub const MODULE_COL_SIGNER: usize = 9;
pub const MODULE_COL_MODIFIED: usize = 10;
pub const MODULE_COL_LOAD_TIME: usize = 11;

pub fn modules_table() -> DetailTable {
    DetailTable::new(
        &[
            ("序号", 44.0),
            ("名称", 160.0),
            ("基址", 120.0),
            ("大小", 86.0),
            ("路径", 320.0),
            ("描述", 160.0),
            ("版本", 90.0),
            ("公司名", 110.0),
            ("签名状态", 88.0),
            ("签名者", 160.0),
            ("文件修改时间", 150.0),
            ("加载时间", 150.0),
        ],
        &[2, 3],
    )
}

pub fn handles_table() -> DetailTable {
    DetailTable::new(
        &[
            ("类型", 100.0),
            ("名称", 360.0),
            ("值", 80.0),
            ("访问权限", 100.0),
            ("对象地址", 110.0),
        ],
        &[2, 3, 4],
    )
}

pub fn memory_table() -> DetailTable {
    DetailTable::new(
        &[
            ("地址", 140.0),
            ("大小", 84.0),
            ("属性", 165.0),
            ("状态", 100.0),
            ("类型", 96.0),
            ("基址", 140.0),
            ("区域", 150.0),
            ("模块", 290.0),
        ],
        &[0, 1, 5],
    )
}

pub fn network_table() -> DetailTable {
    DetailTable::new(
        &[
            ("协议", 60.0),
            ("本地地址", 145.0),
            ("远程地址", 140.0),
            ("状态", 96.0),
            ("发送", 80.0),
            ("接收", 80.0),
            ("上传速率", 82.0),
            ("下载速率", 82.0),
            ("PID", 56.0),
            ("进程路径", 290.0),
        ],
        &[],
    )
}

pub fn windows_table() -> DetailTable {
    DetailTable::new(
        &[
            ("句柄", 84.0),
            ("标题", 180.0),
            ("类名", 170.0),
            ("可见", 46.0),
            ("WndProc", 130.0),
            ("父窗口", 90.0),
            ("PID", 54.0),
            ("TID", 64.0),
            ("路径", 280.0),
        ],
        &[0, 4, 5],
    )
}

pub fn groups_table() -> DetailTable {
    DetailTable::new(&[("名称", 300.0), ("标志", 560.0)], &[])
}

pub fn privileges_table() -> DetailTable {
    DetailTable::new(&[("名称", 280.0), ("状态", 110.0), ("描述", 470.0)], &[])
}

pub fn claims_table() -> DetailTable {
    DetailTable::new(
        &[
            ("范围", 60.0),
            ("名称", 220.0),
            ("类型", 90.0),
            ("标志", 90.0),
            ("值", 380.0),
        ],
        &[],
    )
}

pub fn env_table() -> DetailTable {
    DetailTable::new(&[("名称", 260.0), ("值", 620.0)], &[])
}

pub fn kcb_table() -> DetailTable {
    DetailTable::new(
        &[
            ("序号", 52.0),
            ("名称", 190.0),
            ("地址", 130.0),
            ("路径", 230.0),
            ("描述", 210.0),
            ("公司", 140.0),
        ],
        &[2],
    )
}

pub fn peb_table() -> DetailTable {
    DetailTable::new(
        &[
            ("偏移", 70.0),
            ("名称", 230.0),
            ("值", 170.0),
            ("附加信息", 380.0),
        ],
        &[0, 2],
    )
}

pub fn memscan_table() -> DetailTable {
    DetailTable::new(
        &[
            ("类型", 100.0),
            ("名称", 250.0),
            ("地址", 140.0),
            ("Origin", 150.0),
            ("Hooked", 150.0),
            ("附加信息", 250.0),
        ],
        &[2, 3, 4],
    )
}

pub fn eprocess_table() -> DetailTable {
    DetailTable::new(
        &[
            ("偏移", 70.0),
            ("名称", 230.0),
            ("值", 170.0),
            ("附加信息", 380.0),
        ],
        &[0, 2],
    )
}

pub fn thread_basic_table() -> DetailTable {
    DetailTable::new(&[("名称", 150.0), ("值", 820.0)], &[])
}

pub fn thread_peb_table() -> DetailTable {
    DetailTable::new(
        &[
            ("偏移", 80.0),
            ("名称", 230.0),
            ("值", 170.0),
            ("附加信息", 280.0),
        ],
        &[0, 2],
    )
}

pub fn thread_stack_table() -> DetailTable {
    DetailTable::new(
        &[
            ("偏移", 80.0),
            ("地址", 230.0),
            ("符号显示", 170.0),
            ("附加信息", 280.0),
        ],
        &[0, 2],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn memory(state: &str, kind: &str, protect: u32) -> MemoryInfo {
        MemoryInfo {
            address: 0x1000,
            size: 0x1000,
            base: 0x1000,
            protect,
            state: state.into(),
            kind: kind.into(),
            area: "area".into(),
            module: String::new(),
        }
    }

    #[test]
    fn memory_filter_combinations_and_private_exec_classification() {
        let free = memory("MEM_FREE", "-", 0);
        let private_exec = memory("MEM_COMMIT", "MEM_PRIVATE", 0x40);
        let private_read = memory("MEM_COMMIT", "MEM_PRIVATE", 0x04);
        let image_exec = memory("MEM_COMMIT", "MEM_IMAGE", 0x20);
        assert!(is_private_executable(&private_exec));
        assert!(!is_private_executable(&private_read));
        assert!(!is_private_executable(&image_exec));
        assert!(!memory_row_visible(
            Some(&free),
            true,
            false,
            false,
            false,
            false
        ));
        assert!(memory_row_visible(
            Some(&free),
            false,
            false,
            false,
            false,
            false
        ));
        assert!(!memory_row_visible(
            Some(&free),
            false,
            false,
            false,
            true,
            false
        ));
        assert!(memory_row_visible(
            Some(&private_read),
            false,
            false,
            false,
            false,
            false
        ));
        assert!(!memory_row_visible(
            Some(&private_read),
            false,
            true,
            false,
            false,
            false
        ));
        assert!(memory_row_visible(
            Some(&image_exec),
            false,
            false,
            true,
            false,
            false
        ));
        assert!(!memory_row_visible(
            Some(&private_exec),
            false,
            false,
            true,
            false,
            false
        ));
    }

    #[test]
    fn thread_and_handle_filter_helpers() {
        let mut row = vec![String::new(); 10];
        row[THREAD_COL_PATH] = "C:\\Windows\\System32\\ntdll.dll".into();
        row[THREAD_COL_COMPANY] = "Microsoft Corporation".into();
        assert!(thread_is_system(&row));
        assert!(!thread_row_visible(&row, None, true, false));
        let mut external = vec![String::new(); 10];
        external[THREAD_COL_PATH] = "C:\\Tools\\evil.exe".into();
        assert!(!thread_row_visible(&external, None, false, true));
        assert!(thread_row_visible(
            &external,
            Some("row-non-module"),
            false,
            true
        ));
        let handle = HandleInfo {
            kind: "File".into(),
            name: "x".into(),
            name_known: true,
            handle: 4,
            access: 1,
            object: 2,
        };
        assert!(handle_row_visible(Some(&handle), false, Some("File")));
        assert!(!handle_row_visible(Some(&handle), false, Some("Event")));
        let unnamed = HandleInfo {
            name: String::new(),
            ..handle.clone()
        };
        assert!(!handle_row_visible(Some(&unnamed), true, None));
        let unknown_name = HandleInfo {
            name_known: false,
            ..unnamed
        };
        assert!(handle_row_visible(Some(&unknown_name), true, None));
    }
}
