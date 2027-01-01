use crate::messages::tr;
use crate::ui::toast::ToastMessage;
use cpui::t;
use cpui::{Bitmap, Style, Ui};
use std::time::{Duration, Instant};

use crate::app::App;
use crate::domain::process::ProcessNode;
use crate::domain::process_details::{
    CallbackInfo, DetailTable, ProcessDetails, ProcessDetailsScope,
};
use crate::services::background::{DataJobKey, DataJobValue, SymbolLoadResult};
use crate::ui::controls::table::row_class_has;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct FilteredTableKey {
    source: usize,
    flags: u8,
    overrides_revision: u64,
    handle_kind_hash: u64,
}

pub(crate) struct FilteredPropTableCache {
    key: FilteredTableKey,
    table: DetailTable,
}

const INTEGRITY_LEVELS: &[(u32, &str)] = &[
    (0x0000, "Untrusted"),
    (0x1000, "Low"),
    (0x2000, "Medium"),
    (0x2100, "Medium Plus"),
    (0x3000, "High"),
    (0x4000, "System"),
];

pub(crate) fn integrity_index(name: &str) -> usize {
    INTEGRITY_LEVELS
        .iter()
        .position(|(_, level)| *level == name)
        .unwrap_or(2)
}

fn localized_groups(table: &DetailTable) -> DetailTable {
    let mut table = table.clone();
    for row in &mut table.rows {
        if let Some(flags) = row.get_mut(1) {
            let parts: Vec<String> = flags
                .split(", ")
                .map(|part| tr(part).into_owned())
                .collect();
            *flags = parts.join(", ");
        }
    }
    table
}

/// 在进程树中按 PID 查找进程图标。
pub(crate) fn process_icon_for_pid(nodes: &[ProcessNode], pid: u32) -> Option<Bitmap> {
    for node in nodes {
        if node.pid.parse::<u32>().ok() == Some(pid) && node.icon.is_some() {
            return node.icon.clone();
        }
        if let Some(icon) = process_icon_for_pid(&node.children, pid) {
            return Some(icon);
        }
    }
    None
}

pub(crate) const PROPERTY_TABS: &[(usize, &str)] = &[
    (0, "基本信息"),
    (1, "线程"),
    (2, "模块"),
    (3, "句柄"),
    (4, "内存"),
    (5, "网络"),
    (6, "窗口"),
    (7, "安全"),
    (8, "环境变量"),
    (9, "内核回调表"),
    (10, "PEB"),
    (11, "内存扫描"),
    (12, "进程保护"),
];

fn detail_menu(_pid: u32, tab: usize) -> Option<String> {
    match tab {
        1 => Some("p_thread".to_owned()),
        2 => Some("p_module".to_owned()),
        3 => Some("p_handle".to_owned()),
        4 => Some("p_memory".to_owned()),
        5 => Some("p_network".to_owned()),
        6 => Some("p_window".to_owned()),
        8 => Some("p_env".to_owned()),
        9 => Some("p_kcb".to_owned()),
        10 => Some("p_peb".to_owned()),
        11 => Some("p_memscan".to_owned()),
        _ => None,
    }
}

/// 标签页对应的数据采集组；同一组内的数据是一起获取的，切换时连带刷新。
pub(crate) fn process_tab_scope(tab: usize) -> Option<ProcessDetailsScope> {
    use ProcessDetailsScope as Scope;
    match tab {
        0 => Some(Scope::BASIC | Scope::SECURITY),
        1 => Some(Scope::THREADS),
        2 => Some(Scope::MODULES),
        5 => Some(Scope::NETWORK),
        6 => Some(Scope::WINDOWS),
        7 => Some(Scope::SECURITY),
        8 => Some(Scope::ENV),
        9 => Some(Scope::KCB),
        10 => Some(Scope::PEB),
        12 => Some(Scope::PROTECTION),
        _ => None,
    }
}

pub(crate) fn is_system_module_row(row: &[String]) -> bool {
    row.get(crate::domain::process_details::MODULE_COL_COMPANY)
        .map(|value| value.trim().to_ascii_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

fn render_loading_message(ui: &mut Ui<'_>, text: &str) {
    ui.column()
        .w_fill()
        .h_fill()
        .items_center()
        .justify_center()
        .children(|ui| {
            ui.text(text).muted();
        });
}

fn render_details_loading(ui: &mut Ui<'_>) {
    render_loading_message(ui, &t!("loading_process_information").to_string());
}

fn thread_loading_table(tab: usize) -> DetailTable {
    use crate::domain::process_details::{
        thread_basic_table, thread_peb_table, thread_stack_table,
    };
    let table = match tab {
        0 => thread_basic_table(),
        1 | 2 => thread_peb_table(),
        _ => thread_stack_table(),
    };
    table
}

fn loading_table_for_tab(tab: usize) -> Option<DetailTable> {
    use crate::domain::process_details::{
        env_table, kcb_table, modules_table, network_table, peb_table, threads_table, windows_table,
    };
    Some(match tab {
        1 => threads_table(),
        2 => modules_table(),
        5 => network_table(),
        6 => windows_table(),
        8 => env_table(),
        9 => kcb_table(),
        10 => peb_table(),
        _ => return None,
    })
}

/// 同一个模块内待解析符号的地址集合。
pub(crate) struct SymbolGroup {
    path: String,
    module_base: u64,
    module_size: u64,
    addresses: Vec<u64>,
}

fn group_symbol_addresses(groups: HashMap<(String, u64, u64), Vec<u64>>) -> Vec<SymbolGroup> {
    let mut result: Vec<SymbolGroup> = groups
        .into_iter()
        .map(|((path, module_base, module_size), mut addresses)| {
            addresses.sort_unstable();
            addresses.dedup();
            SymbolGroup {
                path,
                module_base,
                module_size,
                addresses,
            }
        })
        .collect();
    result.sort_by(|a, b| a.path.cmp(&b.path).then(a.module_base.cmp(&b.module_base)));
    result
}

fn kcb_symbol_groups(records: &[CallbackInfo]) -> Vec<SymbolGroup> {
    let mut groups: HashMap<(String, u64, u64), Vec<u64>> = HashMap::new();
    for record in records {
        if record.path.trim().is_empty() || record.module_base == 0 {
            continue;
        }
        groups
            .entry((record.path.clone(), record.module_base, record.module_size))
            .or_default()
            .push(record.address);
    }
    group_symbol_addresses(groups)
}

pub(crate) fn group_frames_by_module(
    frames: &[u64],
    modules: &[(String, String, u64, u64)],
) -> Vec<SymbolGroup> {
    let mut sorted: Vec<&(String, String, u64, u64)> = modules
        .iter()
        .filter(|(_, path, base, size)| !path.trim().is_empty() && *base != 0 && *size != 0)
        .collect();
    sorted.sort_by_key(|(_, _, base, _)| *base);
    let mut groups: HashMap<(String, u64, u64), Vec<u64>> = HashMap::new();
    for &address in frames {
        let end = sorted.partition_point(|(_, _, base, _)| *base <= address);
        let Some((_, path, base, size)) = sorted[..end]
            .iter()
            .rev()
            .find(|(_, _, base, size)| address < base.saturating_add(*size))
        else {
            continue;
        };
        groups
            .entry((path.clone(), *base, *size))
            .or_default()
            .push(address);
    }
    group_symbol_addresses(groups)
}

/// 后台线程调用：下载/解析各模块符号，返回地址到符号名的映射与错误。
pub(crate) fn resolve_symbol_groups(
    pid: u32,
    groups: Vec<SymbolGroup>,
    cache_dir: &str,
    symbol_repo: usize,
) -> SymbolLoadResult {
    let mut symbols: HashMap<u64, String> = HashMap::new();
    let mut errors = Vec::new();
    for group in groups {
        match crate::windows::process::process_details::resolve_symbols_with_cache(
            pid,
            &group.path,
            group.module_base,
            group.module_size,
            &group.addresses,
            cache_dir,
            symbol_repo,
        ) {
            Ok(results) => {
                for (address, symbol) in results {
                    if let Some(symbol) = symbol {
                        symbols.insert(address, symbol);
                    }
                }
            }
            Err(error) => {
                let error = error.to_string();
                if !errors.contains(&error) {
                    errors.push(error);
                }
            }
        }
    }
    let mut symbols: Vec<(u64, String)> = symbols.into_iter().collect();
    symbols.sort_by_key(|(address, _)| *address);
    SymbolLoadResult { symbols, errors }
}

/// 弱加载：仅从本地 PDB 缓存解析符号，不触发下载。
pub(crate) fn resolve_cached_symbol_groups(
    pid: u32,
    groups: Vec<SymbolGroup>,
    cache_dir: &str,
) -> HashMap<u64, String> {
    let mut symbols: HashMap<u64, String> = HashMap::new();
    for group in groups {
        match crate::windows::process::process_details::resolve_symbols_from_cache(
            pid,
            &group.path,
            group.module_base,
            group.module_size,
            &group.addresses,
            cache_dir,
        ) {
            Ok(Some(results)) => {
                for (address, symbol) in results {
                    if let Some(symbol) = symbol {
                        symbols.insert(address, symbol);
                    }
                }
            }
            Ok(None) => {}
            Err(error) => {
                log::debug!("符号缓存解析失败：{error}");
            }
        }
    }
    symbols
}

fn parse_row_address(value: &str) -> Option<u64> {
    let address = value
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    u64::from_str_radix(address, 16).ok()
}

fn thread_stack_addresses(
    proc_details: &HashMap<u32, ProcessDetails>,
    pid: u32,
    tid: u32,
) -> Option<Vec<u64>> {
    let thread = proc_details
        .get(&pid)?
        .thread_details
        .iter()
        .find(|thread| thread.tid == tid)?;
    Some(
        thread
            .stack
            .rows
            .iter()
            .filter_map(|row| {
                let address = parse_row_address(row.get(1)?)?;
                (address >= 0x10000).then_some(address)
            })
            .collect(),
    )
}

fn apply_kcb_symbols(
    proc_details: &mut HashMap<u32, ProcessDetails>,
    pid: u32,
    symbols: &HashMap<u64, String>,
) -> usize {
    let Some(details) = proc_details.get_mut(&pid) else {
        return 0;
    };
    if symbols.is_empty() {
        return 0;
    }
    let mut updates: Vec<(usize, String)> = Vec::new();
    for (index, record) in details.kcb_records.iter_mut().enumerate() {
        if let Some(symbol) = symbols.get(&record.address) {
            record.name = symbol.clone();
            updates.push((index, symbol.clone()));
        }
    }
    let resolved = updates.len();
    let kcb = std::sync::Arc::make_mut(&mut details.kcb);
    for (index, symbol) in updates {
        if let Some(row) = kcb.rows.get_mut(index)
            && row.len() > 1
        {
            row[1] = symbol;
        }
    }
    resolved
}

fn apply_thread_stack_symbols(
    proc_details: &mut HashMap<u32, ProcessDetails>,
    pid: u32,
    tid: u32,
    symbols: &HashMap<u64, String>,
) -> usize {
    let Some(thread) = proc_details.get_mut(&pid).and_then(|details| {
        details
            .thread_details
            .iter_mut()
            .find(|thread| thread.tid == tid)
    }) else {
        return 0;
    };
    if symbols.is_empty() {
        return 0;
    }
    let mut resolved = 0;
    for row in &mut thread.stack.rows {
        if row.len() <= 2 {
            continue;
        }
        let Some(address) = parse_row_address(&row[1]) else {
            continue;
        };
        if let Some(symbol) = symbols.get(&address) {
            row[2] = symbol.clone();
            resolved += 1;
        }
    }
    resolved
}

fn symbol_result_toast(resolved: usize, errors: &[String]) -> Option<ToastMessage> {
    if resolved > 0 {
        Some(ToastMessage::info(
            t!("memrw_symbols_loaded", count = resolved).to_string(),
        ))
    } else if let Some(error) = errors.first() {
        Some(ToastMessage::error(format!(
            "{}: {}",
            t!("load_symbols"),
            error
        )))
    } else {
        log::warn!("No symbols found");
        Some(ToastMessage::warn(t!("memrw_no_symbols").to_string()))
    }
}

/// 进程详情重新采集后，把之前已加载的符号按地址套用到新结果上，
/// 避免刷新属性/线程窗口时丢失已下载的符号。
pub(crate) fn carry_over_process_symbols(old: &ProcessDetails, details: &mut ProcessDetails) {
    if old.kcb_symbols_auto_attempted && !old.kcb_records.is_empty() {
        let symbols: HashMap<u64, String> = old
            .kcb_records
            .iter()
            .filter(|record| !record.name.is_empty())
            .map(|record| (record.address, record.name.clone()))
            .collect();
        if !symbols.is_empty() {
            let mut updates: Vec<(usize, String)> = Vec::new();
            for (index, record) in details.kcb_records.iter_mut().enumerate() {
                if let Some(symbol) = symbols.get(&record.address) {
                    record.name = symbol.clone();
                    updates.push((index, symbol.clone()));
                }
            }
            let kcb = std::sync::Arc::make_mut(&mut details.kcb);
            for (index, symbol) in updates {
                if let Some(row) = kcb.rows.get_mut(index)
                    && row.len() > 1
                {
                    row[1] = symbol;
                }
            }
        }
    }
    if !old.thread_details.is_empty() && !details.thread_details.is_empty() {
        for thread in &mut details.thread_details {
            let Some(old_thread) = old
                .thread_details
                .iter()
                .find(|old_thread| old_thread.tid == thread.tid)
            else {
                continue;
            };
            if !old_thread.stack_symbols_auto_attempted {
                continue;
            }
            thread.stack_symbols_auto_attempted = true;
            let mut symbols: HashMap<u64, String> = HashMap::new();
            for row in &old_thread.stack.rows {
                if row.len() <= 2 || row[2].is_empty() {
                    continue;
                }
                if let Some(address) = parse_row_address(&row[1]) {
                    symbols.insert(address, row[2].clone());
                }
            }
            if symbols.is_empty() {
                continue;
            }
            for row in &mut thread.stack.rows {
                if row.len() <= 2 {
                    continue;
                }
                if let Some(address) = parse_row_address(&row[1])
                    && let Some(symbol) = symbols.get(&address)
                {
                    row[2] = symbol.clone();
                }
            }
        }
    }
}

impl App {
    fn ensure_process_entry(&mut self, pid: u32) {
        self.proc_details
            .entry(pid)
            .or_insert_with(|| crate::domain::process_details::ProcessDetails::empty(pid));
    }

    pub(crate) fn refresh_process_tab(&mut self, pid: u32, tab: usize) {
        if tab == 2 {
            self.invalidate_module_signature_auto(pid);
        }
        let base_loaded = self
            .proc_details
            .get(&pid)
            .is_some_and(|details| details.base_loaded);
        if !base_loaded {
            // 首次进入只加载当前 tab 所需 scope（无对应 scope 的 tab 至少加载基础信息），
            // 其余数据由后续切换 tab 时按需加载。
            let initial = process_tab_scope(tab).unwrap_or(ProcessDetailsScope::BASIC);
            self.refresh_process_scope(pid, initial);
        } else if let Some(scope) = process_tab_scope(tab) {
            self.refresh_process_scope(pid, scope);
        }
        match tab {
            3 => self.refresh_process_handles(pid),
            4 => self.refresh_process_memory(pid),
            11 => self.refresh_process_memscan(pid),
            _ => {}
        }
    }

    pub(crate) fn run_process_aux_operation_job(
        &mut self,
        pid: u32,
        action: crate::application::process::ProcessAuxAction,
    ) {
        use crate::application::process::ProcessAuxAction as Action;
        match action {
            Action::Memory => self.refresh_process_memory_job(pid),
            Action::Handles => self.refresh_process_handles_job(pid),
            Action::MemScan => self.refresh_process_memscan_job(pid),
            Action::Network => self.refresh_process_network_job(pid),
            Action::KcbSymbols => self.load_process_kcb_symbols_async_job(pid),
            Action::ThreadStackSymbols(tid) => self.load_thread_stack_symbols_async_job(pid, tid),
        }
    }

    pub(crate) fn refresh_process_memory(&mut self, pid: u32) {
        let request = crate::application::process::ProcessAuxRequest::new(
            pid,
            crate::application::process::ProcessAuxAction::Memory,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_process_handles(&mut self, pid: u32) {
        let request = crate::application::process::ProcessAuxRequest::new(
            pid,
            crate::application::process::ProcessAuxAction::Handles,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn refresh_process_memscan(&mut self, pid: u32) {
        let request = crate::application::process::ProcessAuxRequest::new(
            pid,
            crate::application::process::ProcessAuxAction::MemScan,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn load_process_kcb_symbols_async(&mut self, pid: u32) {
        let request = crate::application::process::ProcessAuxRequest::new(
            pid,
            crate::application::process::ProcessAuxAction::KcbSymbols,
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn load_thread_stack_symbols_async(&mut self, pid: u32, tid: u32) {
        let request = crate::application::process::ProcessAuxRequest::new(
            pid,
            crate::application::process::ProcessAuxAction::ThreadStackSymbols(tid),
        );
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn ensure_process_memory(&mut self, pid: u32) {
        if self
            .proc_details
            .get(&pid)
            .is_some_and(|details| details.memory_loaded)
            || self.data_jobs.is_pending(&DataJobKey::ProcessMemory(pid))
        {
            return;
        }
        self.refresh_process_memory(pid);
    }

    pub(crate) fn refresh_process_memory_job(&mut self, pid: u32) {
        log::debug!("Starting background MEMORY process query");
        self.ensure_process_entry(pid);
        self.submit_cancellable_data_job(
            DataJobKey::ProcessMemory(pid),
            move |cancel| -> Result<DataJobValue, crate::application::error::AppError> {
                let (table, records) =
                    crate::windows::process::process_details::query_memory_cancellable_result(
                        pid,
                        Some(&cancel),
                    )?;
                Ok(DataJobValue::ProcessMemory(table, records))
            },
            true,
        );
    }

    pub(crate) fn ensure_process_handles(&mut self, pid: u32) {
        if self
            .proc_details
            .get(&pid)
            .is_some_and(|details| details.handles_loaded)
            || self.data_jobs.is_pending(&DataJobKey::ProcessHandles(pid))
        {
            return;
        }
        self.refresh_process_handles(pid);
    }

    pub(crate) fn refresh_process_handles_job(&mut self, pid: u32) {
        log::debug!("Starting background HANDLES process query");
        self.ensure_process_entry(pid);
        self.submit_cancellable_data_job(
            DataJobKey::ProcessHandles(pid),
            move |cancel| {
                if cancel.is_cancelled() {
                    return Err(crate::application::error::AppError::Background(
                        crate::application::error::BackgroundError::Cancelled,
                    ));
                }
                let (table, records) = crate::windows::process::process_details::query_handles(pid);
                Ok(DataJobValue::ProcessHandles(table, records))
            },
            true,
        );
    }

    pub(crate) fn ensure_process_memscan(&mut self, pid: u32) {
        if self
            .proc_details
            .get(&pid)
            .is_some_and(|details| details.memscan_loaded)
            || self.data_jobs.is_pending(&DataJobKey::MemScan(pid))
        {
            return;
        }
        self.refresh_process_memscan(pid);
    }

    pub(crate) fn refresh_process_memscan_job(&mut self, pid: u32) {
        log::debug!("Starting background MEMSCAN process query");
        self.ensure_process_entry(pid);
        self.submit_cancellable_data_job(
            DataJobKey::MemScan(pid),
            move |cancel| -> Result<DataJobValue, crate::application::error::AppError> {
                let (table, records) =
                    crate::windows::process::process_details::query_memscan_cancellable(
                        pid, &cancel,
                    );
                Ok(DataJobValue::MemScan(table, records))
            },
            true,
        );
    }

    /// 弱加载：仅从本地 PDB 缓存解析内核回调表符号，不触发下载。
    pub(crate) fn load_process_kcb_symbols_from_cache(&mut self, pid: u32) -> usize {
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let records = match self.proc_details.get(&pid) {
            Some(details) => details.kcb_records.clone(),
            None => return 0,
        };
        let groups = kcb_symbol_groups(&records);
        let symbols = resolve_cached_symbol_groups(pid, groups, &cache_dir);
        let resolved = apply_kcb_symbols(&mut self.proc_details, pid, &symbols);
        if let Some(details) = self.proc_details.get_mut(&pid) {
            details.kcb_symbols_auto_attempted = true;
        }
        if resolved > 0 {
            log::debug!("Loaded cached callback symbols");
        }
        resolved
    }

    /// 异步加载内核回调表符号：后台下载/解析 PDB，完成后合入缓存并在窗口仍打开时刷新。
    pub(crate) fn load_process_kcb_symbols_async_job(&mut self, pid: u32) {
        let key = DataJobKey::ProcessKcbSymbols(pid);
        if self.data_jobs.is_pending(&key) {
            self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
            return;
        }
        let records = match self.proc_details.get(&pid) {
            Some(details) if !details.kcb_records.is_empty() => details.kcb_records.clone(),
            _ => {
                log::warn!("No data available");
                self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                return;
            }
        };
        let groups = kcb_symbol_groups(&records);
        if groups.is_empty() {
            log::warn!("No symbols found");
            self.notify_toast(Some(ToastMessage::warn(t!("memrw_no_symbols").to_string())));
            return;
        }
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let symbol_repo = self.k_sym_repo;
        log::debug!("Start loading callback symbols in background");
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                Ok(DataJobValue::ProcessKcbSymbols(resolve_symbol_groups(
                    pid,
                    groups,
                    &cache_dir,
                    symbol_repo,
                )))
            },
            false,
        );
        self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
    }

    /// 合入后台返回的内核回调表符号；窗口已关闭时结果仍保留在进程详情缓存中。
    pub(crate) fn finish_process_kcb_symbols(&mut self, pid: u32, result: SymbolLoadResult) {
        let symbols: HashMap<u64, String> = result.symbols.into_iter().collect();
        let resolved = apply_kcb_symbols(&mut self.proc_details, pid, &symbols);
        if let Some(details) = self.proc_details.get_mut(&pid) {
            details.kcb_symbols_auto_attempted = true;
        }
        if resolved > 0 {
            log::debug!("Loaded callback symbols (download)");
        } else if let Some(error) = result.errors.first() {
            log::error!("无法解析进程回调符号：{error}");
        }
        let visible = self.windows.values().any(|state| {
            matches!(
                &state.kind,
                crate::ui::windows::WindowKind::Properties { pid: p, .. } if *p == pid
            )
        }) || (self.inspector_open
            && self.inspector_details_pid == Some(pid)
            && self.inspector_details_tab == Some(9));
        if visible {
            self.notify_toast(symbol_result_toast(resolved, &result.errors));
        }
    }

    /// 弱加载：仅从本地 PDB 缓存解析线程栈帧符号，不触发下载。
    pub(crate) fn load_thread_stack_symbols_from_cache(&mut self, pid: u32, tid: u32) -> usize {
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let frames = match thread_stack_addresses(&self.proc_details, pid, tid) {
            Some(frames) => frames,
            None => return 0,
        };
        let modules = crate::windows::process::process_details::module_ranges(pid);
        let groups = group_frames_by_module(&frames, &modules);
        let symbols = resolve_cached_symbol_groups(pid, groups, &cache_dir);
        let resolved = apply_thread_stack_symbols(&mut self.proc_details, pid, tid, &symbols);
        if let Some(thread) = self.proc_details.get_mut(&pid).and_then(|details| {
            details
                .thread_details
                .iter_mut()
                .find(|thread| thread.tid == tid)
        }) {
            thread.stack_symbols_auto_attempted = true;
        }
        if resolved > 0 {
            log::debug!("Loaded cached stack frame symbols");
        }
        resolved
    }

    /// 异步加载线程栈帧符号：后台枚举模块并下载/解析 PDB，完成后刷新或缓存。
    pub(crate) fn load_thread_stack_symbols_async_job(&mut self, pid: u32, tid: u32) {
        let key = DataJobKey::ThreadStackSymbols(pid, tid);
        if self.data_jobs.is_pending(&key) {
            self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
            return;
        }
        let frames = match thread_stack_addresses(&self.proc_details, pid, tid) {
            Some(frames) if !frames.is_empty() => frames,
            Some(_) => {
                log::warn!("No symbols found");
                self.notify_toast(Some(ToastMessage::warn(t!("memrw_no_symbols").to_string())));
                return;
            }
            None => {
                log::warn!("No data available");
                self.notify_toast(Some(ToastMessage::warn(t!("no_data_2").to_string())));
                return;
            }
        };
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let symbol_repo = self.k_sym_repo;
        log::debug!("Start loading stack frame symbols in background");
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                let modules = crate::windows::process::process_details::module_ranges(pid);
                let groups = group_frames_by_module(&frames, &modules);
                Ok(DataJobValue::ThreadStackSymbols(resolve_symbol_groups(
                    pid,
                    groups,
                    &cache_dir,
                    symbol_repo,
                )))
            },
            false,
        );
        self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
    }

    /// 合入后台返回的线程栈符号；线程窗口已关闭时结果仍保留在进程详情缓存中。
    pub(crate) fn finish_thread_stack_symbols(
        &mut self,
        pid: u32,
        tid: u32,
        result: SymbolLoadResult,
    ) {
        let symbols: HashMap<u64, String> = result.symbols.into_iter().collect();
        let resolved = apply_thread_stack_symbols(&mut self.proc_details, pid, tid, &symbols);
        if let Some(thread) = self.proc_details.get_mut(&pid).and_then(|details| {
            details
                .thread_details
                .iter_mut()
                .find(|thread| thread.tid == tid)
        }) {
            thread.stack_symbols_auto_attempted = true;
        }
        if resolved > 0 {
            log::debug!("Loaded stack frame symbols (download)");
        } else if let Some(error) = result.errors.first() {
            log::error!("无法解析线程栈符号：{error}");
        }
        let visible = self.windows.values().any(|state| match &state.kind {
            crate::ui::windows::WindowKind::ThreadInfo { pid: p, tid: t, .. } => {
                *p == pid && t.is_none_or(|t| t == tid)
            }
            _ => false,
        });
        if visible {
            self.notify_toast(symbol_result_toast(resolved, &result.errors));
        }
    }

    pub(crate) fn refresh_process_network_job(&mut self, pid: u32) {
        let key = DataJobKey::ProcessNetwork(pid);
        if self.data_jobs.is_pending(&key) {
            return;
        }
        self.ensure_process_entry(pid);
        let path = self
            .proc_details
            .get(&pid)
            .map(|details| details.path.clone())
            .unwrap_or_default();
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                let (table, records) =
                    crate::windows::process::process_details::query_network(pid, &path);
                Ok(DataJobValue::ProcessNetwork(table, records))
            },
            true,
        );
    }

    fn refresh_network_if_due(&mut self, ui: &mut Ui<'_>, pid: u32) {
        if !self.network_auto_refresh {
            self.network_refresh_due = None;
            return;
        }
        let now = Instant::now();
        if self.network_refresh_due.is_none_or(|due| now >= due) {
            self.network_refresh_due = Some(now + Duration::from_secs(1));
            let request = crate::application::process::ProcessAuxRequest::new(
                pid,
                crate::application::process::ProcessAuxAction::Network,
            );
            let _ = self.execute_passive(
                Ok(request),
                crate::application::operation::PassiveOrigin::AutoRefresh {
                    scope: "process_network".to_owned(),
                },
            );
        }
        if let Some(due) = self.network_refresh_due {
            let wait = due
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(1));
            ui.request_repaint_after(wait);
        }
    }

    fn prune_network_highlights(&mut self, ui: &mut Ui<'_>, pid: u32) {
        let now = Instant::now();
        let Some(details) = self.proc_details.get_mut(&pid) else {
            return;
        };
        details.tick_network(now);
        if let Some(next) = details.next_network_deadline()
            && next > now
        {
            ui.request_repaint_after(next - now);
        }
    }

    /// 为网络表的“进程路径”列准备应用图标；同一 PID 只解析一次。
    pub(crate) fn ensure_network_icon(&mut self, pid: u32, path: &str) {
        let key = crate::domain::process_details::network_icon_key(pid);
        if self.icons.has_cached(&key) {
            return;
        }
        let path = path.trim();
        let known_path = !path.is_empty() && path != "-";
        let icon = process_icon_for_pid(&self.processes, pid).or_else(|| {
            if known_path {
                crate::windows::process::process_icons::icon_for_path(path)
            } else {
                None
            }
        });
        if icon.is_some() || known_path {
            self.icons.set_external(&key, icon);
        }
    }

    fn render_detail_table(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        pid: u32,
        tab: usize,
        table: &DetailTable,
        show_filter: bool,
    ) {
        self.detail_table(ui, host, table, detail_menu(pid, tab), show_filter);
    }

    pub fn properties_window(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        tab: &mut usize,
        sec_tab: &mut usize,
        last_refreshed_tab: &mut Option<usize>,
    ) {
        let tabs: Vec<(usize, String)> = PROPERTY_TABS
            .iter()
            .map(|(index, label)| (*index, tr(label).into_owned()))
            .collect();
        crate::ui::classic_tabs(ui, tab, &tabs);
        let tab_index = (*tab).min(PROPERTY_TABS.len().saturating_sub(1));
        let entering = last_refreshed_tab.is_none();
        let switched = last_refreshed_tab.is_some_and(|last| last != *tab);
        if entering || switched {
            // Each property view is a new navigation surface; let a passive admin-required
            // failure from this tab pulse the toolbar shield even if another tab latched it.
            self.admin_hint.reset_latch();
        }
        if *last_refreshed_tab != Some(*tab) {
            let switched = last_refreshed_tab.is_some();
            *last_refreshed_tab = Some(*tab);
            if switched && self.last_property_tab != tab_index {
                self.last_property_tab = tab_index;
                self.save_config();
            }
            self.with_auto_refresh("process_properties", |app| {
                app.refresh_process_tab(pid, *tab)
            });
            if *tab == 7
                && let Some(details) = self.proc_details.get(&pid)
            {
                *sec_tab = integrity_index(&details.security_integrity);
            }
        }
        ui.separator();
        self.render_property_tab(ui, pid, *tab, sec_tab);
    }

    /// 渲染属性页的单个标签内容；属性窗口与进程页左下角检查器共用。
    fn render_loading_detail_table(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        tab: usize,
        table: DetailTable,
    ) {
        let host = format!("prop{pid}-{tab}");
        self.render_detail_table(ui, &host, pid, tab, &table, true);
    }

    pub(crate) fn render_property_tab(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        tab: usize,
        sec_tab: &mut usize,
    ) {
        if tab == 2 {
            self.ensure_module_signatures_auto(pid);
        }
        if self.data_jobs.any_pending() {
            ui.request_repaint_after(Duration::from_millis(100));
        }
        if tab == 0 {
            self.basic_properties_page(ui, pid);
            return;
        }
        if tab == 7 {
            self.security_properties_page(ui, pid, sec_tab);
            return;
        }
        if tab == 12 {
            self.process_protection_page(ui, pid);
            return;
        }
        match tab {
            3 => {
                self.with_auto_refresh("process_properties", |app| app.ensure_process_handles(pid));
                if !self
                    .proc_details
                    .get(&pid)
                    .is_some_and(|details| details.handles_loaded)
                {
                    self.render_loading_detail_table(
                        ui,
                        pid,
                        tab,
                        crate::domain::process_details::handles_table(),
                    );
                    return;
                }
            }
            4 => {
                self.with_auto_refresh("process_properties", |app| app.ensure_process_memory(pid));
                if !self
                    .proc_details
                    .get(&pid)
                    .is_some_and(|details| details.memory_loaded)
                {
                    self.render_loading_detail_table(
                        ui,
                        pid,
                        tab,
                        crate::domain::process_details::memory_table(),
                    );
                    return;
                }
            }
            11 => {
                self.with_auto_refresh("process_properties", |app| app.ensure_process_memscan(pid));
                let empty_scan = self.proc_details.get(&pid).is_none_or(|details| {
                    !details.memscan_loaded && details.memscan.rows.is_empty()
                });
                if empty_scan {
                    self.render_loading_detail_table(
                        ui,
                        pid,
                        tab,
                        crate::domain::process_details::memscan_table(),
                    );
                    return;
                }
            }
            _ => {
                let ensure_scope = process_tab_scope(tab).unwrap_or(ProcessDetailsScope::BASIC);
                self.with_auto_refresh("process_properties", |app| {
                    app.ensure_process_scope(pid, ensure_scope)
                });
                if !self
                    .proc_details
                    .get(&pid)
                    .is_some_and(|details| details.has_loaded_scope(ensure_scope))
                {
                    if let Some(table) = loading_table_for_tab(tab) {
                        self.render_loading_detail_table(ui, pid, tab, table);
                    } else {
                        render_details_loading(ui);
                    }
                    return;
                }
            }
        }
        if tab == 5 {
            self.refresh_network_if_due(ui, pid);
            self.prune_network_highlights(ui, pid);
        }
        if tab == 9 {
            let should_auto = self
                .proc_details
                .get(&pid)
                .is_some_and(|details| !details.kcb_symbols_auto_attempted);
            if should_auto {
                self.load_process_kcb_symbols_from_cache(pid);
            }
        }
        let host = format!("prop{pid}-{tab}");
        let handle_kind = self.handle_kind_filters.get(&host).cloned().flatten();
        let hide_threads = self.thread_hide_system_module || self.thread_non_module_only;
        let hide_modules = self.module_hide_system_module;
        let has_module_overrides = self
            .module_signature_overrides
            .keys()
            .any(|(override_pid, _)| *override_pid == pid);
        let hide_system_memory = self
            .table_hide_system_modules
            .get("p_memory")
            .copied()
            .unwrap_or(false);
        let hide_memory = self.memory_hide_uncommitted
            || self.memory_hide_non_exec
            || self.memory_hide_non_module
            || self.memory_hide_free
            || hide_system_memory;
        let hide_handles = self.handle_hide_unnamed || handle_kind.is_some();
        let filtered = match tab {
            1 => hide_threads,
            2 => hide_modules || has_module_overrides,
            3 => hide_handles,
            4 => hide_memory,
            _ => false,
        };
        if filtered {
            let source = {
                let Some(details) = self.proc_details.get(&pid) else {
                    return;
                };
                match tab {
                    1 => std::sync::Arc::as_ptr(&details.threads) as usize,
                    2 => std::sync::Arc::as_ptr(&details.modules) as usize,
                    3 => std::sync::Arc::as_ptr(&details.handles) as usize,
                    4 => std::sync::Arc::as_ptr(&details.memory) as usize,
                    _ => 0,
                }
            };
            let flags = match tab {
                1 => {
                    u8::from(self.thread_hide_system_module)
                        | (u8::from(self.thread_non_module_only) << 1)
                }
                2 => u8::from(self.module_hide_system_module),
                3 => u8::from(self.handle_hide_unnamed),
                4 => {
                    u8::from(self.memory_hide_uncommitted)
                        | (u8::from(self.memory_hide_non_exec) << 1)
                        | (u8::from(self.memory_hide_non_module) << 2)
                        | (u8::from(self.memory_hide_free) << 3)
                        | (u8::from(hide_system_memory) << 4)
                }
                _ => 0,
            };
            let mut kind_hash = std::collections::hash_map::DefaultHasher::new();
            std::hash::Hash::hash(&handle_kind, &mut kind_hash);
            let key = FilteredTableKey {
                source,
                flags,
                overrides_revision: if tab == 2 {
                    self.module_signature_overrides_revision
                } else {
                    0
                },
                handle_kind_hash: std::hash::Hasher::finish(&kind_hash),
            };
            let cache_key = (pid, tab);
            let table = match self.filtered_prop_tables.remove(&cache_key) {
                Some(entry) if entry.key == key => entry.table,
                _ => match self.build_filtered_property_table(pid, tab) {
                    Some(table) => table,
                    None => return,
                },
            };
            self.render_detail_table(ui, &host, pid, tab, &table, true);
            if self.filtered_prop_tables.len() >= 24 {
                self.filtered_prop_tables.clear();
            }
            self.filtered_prop_tables
                .insert(cache_key, FilteredPropTableCache { key, table });
        } else {
            let Some(table) = self
                .proc_details
                .get(&pid)
                .map(|details| details.table_for_tab_arc(tab, *sec_tab))
            else {
                return;
            };
            self.render_detail_table(ui, &host, pid, tab, table.as_ref(), true);
        }
    }

    fn build_filtered_property_table(&self, pid: u32, tab: usize) -> Option<DetailTable> {
        let details = self.proc_details.get(&pid)?;
        match tab {
            1 => {
                let mut table = details.threads.as_ref().clone();
                table.retain_rows(|index, row| {
                    crate::domain::process_details::thread_row_visible(
                        row,
                        details
                            .threads
                            .row_classes
                            .get(index)
                            .and_then(|class| class.as_deref()),
                        self.thread_hide_system_module,
                        self.thread_non_module_only,
                    )
                });
                Some(table)
            }
            2 => {
                let mut table = self.module_rows_for_pid(pid, details.modules.as_ref().clone());
                if self.module_hide_system_module {
                    table.retain_rows(|_, row| !is_system_module_row(row));
                }
                Some(table)
            }
            3 => {
                let mut table = details.handles.as_ref().clone();
                let host = format!("prop{pid}-3");
                let handle_kind = self.handle_kind_filters.get(&host).cloned().flatten();
                table.retain_rows(|index, _| {
                    let record = details
                        .handles
                        .row_keys
                        .get(index)
                        .and_then(|key| key.parse::<usize>().ok())
                        .and_then(|index| details.handle_records.get(index));
                    crate::domain::process_details::handle_row_visible(
                        record,
                        self.handle_hide_unnamed,
                        handle_kind.as_deref(),
                    )
                });
                Some(table)
            }
            4 => {
                let mut table = details.memory.as_ref().clone();
                let hide_system = self
                    .table_hide_system_modules
                    .get("p_memory")
                    .copied()
                    .unwrap_or(false);
                table.retain_rows(|index, _| {
                    let key = details
                        .memory
                        .row_keys
                        .get(index)
                        .map(String::as_str)
                        .unwrap_or("");
                    let record = key
                        .parse::<usize>()
                        .ok()
                        .and_then(|index| details.memory_records.get(index));
                    crate::domain::process_details::memory_row_visible(
                        record,
                        self.memory_hide_uncommitted,
                        self.memory_hide_non_exec,
                        self.memory_hide_non_module,
                        self.memory_hide_free,
                        hide_system,
                    )
                });
                Some(table)
            }
            _ => None,
        }
    }

    fn basic_properties_page(&mut self, ui: &mut Ui<'_>, pid: u32) {
        self.ensure_process_scope(
            pid,
            ProcessDetailsScope::BASIC | ProcessDetailsScope::SECURITY,
        );
        let Some(details) = self.proc_details.get(&pid) else {
            render_details_loading(ui);
            return;
        };
        if !details.has_loaded_scope(ProcessDetailsScope::BASIC | ProcessDetailsScope::SECURITY) {
            render_details_loading(ui);
            return;
        }
        let name = details.name.clone();
        let path = details.path.clone();
        let command_line = details.command_line.clone();
        let current_dir = details.current_dir.clone();
        let file_version = details.file_version.clone();
        let product_version = details.product_version.clone();
        let company = details.company.clone();
        let start_time = details.start_time.clone();
        let parent = details.parent_display.clone();
        let session = details.security_session.clone();
        let user = details.security_user.clone();
        let bits = details.image_bits.clone();
        let compile_time = details.compile_time.clone();
        let service = details.service.clone();
        let signature = crate::domain::process::find_process_by_pid(&self.processes, pid)
            .and_then(|process| process.signature.clone());
        let signature_status = signature
            .as_ref()
            .map(|result| tr(result.status.label_zh()).into_owned())
            .unwrap_or_else(|| "-".into());
        let signature_signer = signature
            .as_ref()
            .and_then(|result| result.signer.clone())
            .unwrap_or_else(|| "-".into());
        let signature_error = signature.as_ref().and_then(|result| result.error.clone());
        let fallback = if pid == 0 || pid == 4 || !path.trim().is_empty() {
            "procs/app.png"
        } else {
            "procs/folder.png"
        };
        let icon = process_icon_for_pid(&self.processes, pid).or_else(|| self.icons.get(fallback));
        let mut locate = false;
        let mut open_dir = false;
        let props = crate::ui::theme::spec().properties;
        let card_bg = props.card_bg;
        let card_border = props.card_border;
        let icon_size = if props.icon_in_physical_pixels {
            props.icon_size / ui.scale_factor()
        } else {
            props.icon_size
        };
        let value = |text: &str| {
            if text.trim().is_empty() {
                "-".to_owned()
            } else {
                text.to_owned()
            }
        };
        let (_, scroll) = ui.scroll().w_fill().h_fill().children_with_response(|ui| {
            ui.column().w_fill().gap(4).children(|ui| {
                ui.text(t!("image_file")).text_sm();
                ui.container(
                    Style::column()
                        .w_fill()
                        .gap(5)
                        .p(10)
                        .bg(card_bg)
                        .border(1.0, card_border),
                )
                .children(|ui| {
                    ui.row().gap(12).items_start().children(|ui| {
                        if let Some(icon) = icon.as_ref() {
                            ui.image(icon).size(icon_size, icon_size);
                        }
                        ui.column().gap(4).children(|ui| {
                            ui.text(value(&name)).font_semibold();
                            ui.text(value(&company));
                        });
                    });
                    let mut fields = vec![
                        (t!("file_version").to_string(), value(&file_version)),
                        (t!("product_version").to_string(), value(&product_version)),
                        (t!("start_time").to_string(), value(&start_time)),
                        (t!("signature_status").to_string(), signature_status),
                        (t!("signer").to_string(), signature_signer),
                    ];
                    if let Some(error) = signature_error {
                        fields.push((t!("error").to_string(), error));
                    }
                    for (label, text) in fields {
                        ui.row().gap(6).items_center().children(|ui| {
                            ui.text(format!("{label}:")).w(76);
                            ui.text(text).selectable();
                        });
                    }
                    ui.text(format!("{}:", t!("process_path")));
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        let mut path_input = path.clone();
                        ui.text_input(&mut path_input).read_only().w_fill();
                        if ui.button(t!("locate_file")).small().clicked() {
                            locate = true;
                        }
                    });
                    ui.text(format!("{}:", t!("command_line")));
                    let mut command_input = command_line.clone();
                    ui.text_input(&mut command_input)
                        .multiline(5)
                        .read_only()
                        .w_fill();
                    ui.text(format!("{}:", t!("current_directory")));
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        let mut dir_input = current_dir.clone();
                        ui.text_input(&mut dir_input).read_only().w_fill();
                        if ui.button(t!("open_folder_2")).small().clicked() {
                            open_dir = true;
                        }
                    });
                });
                ui.text(t!("other_information")).text_sm();
                ui.container(
                    Style::column()
                        .w_fill()
                        .gap(3)
                        .p(10)
                        .bg(card_bg)
                        .border(1.0, card_border),
                )
                .children(|ui| {
                    for (label, text) in [
                        (t!("parent_process").to_string(), value(&parent)),
                        (t!("session").to_string(), value(&session)),
                        (t!("user").to_string(), value(&user)),
                        (t!("image_arch").to_string(), value(&bits)),
                        (t!("compile_time").to_string(), value(&compile_time)),
                        (t!("service").to_string(), value(&service)),
                    ] {
                        ui.text(format!("{label}: {text}")).selectable();
                    }
                });
            });
        });
        if locate && !path.trim().is_empty() {
            let request = crate::application::shell::OpenShellRequest::new(
                crate::application::shell::ShellOpenTarget::Explorer(path.clone()),
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "process_properties",
                entry: "locate",
            });
            if self.execute_user(Ok(request)).completed().is_some() {
                self.notify_toast(Some(ToastMessage::info(format!(
                    "{}: {name}",
                    t!("located_in_explorer")
                ))));
            }
        }
        if open_dir && !current_dir.trim().is_empty() {
            let request = crate::application::shell::OpenShellRequest::new(
                crate::application::shell::ShellOpenTarget::Folder(current_dir.clone()),
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "process_properties",
                entry: "open_folder",
            });
            if self.execute_user(Ok(request)).completed().is_some() {
                self.notify_toast(Some(ToastMessage::info(t!("open_folder_2").to_string())));
            }
        }
        let host = format!("scroll:prop{pid}-0");
        self.sync_scroll_position(ui, &host, &scroll);
    }

    fn process_protection_page(&mut self, ui: &mut Ui<'_>, pid: u32) {
        self.ensure_process_scope(pid, ProcessDetailsScope::PROTECTION);
        let (table, protection) = {
            let Some(details) = self.proc_details.get(&pid) else {
                render_details_loading(ui);
                return;
            };
            if !details.has_loaded_scope(ProcessDetailsScope::PROTECTION) {
                render_details_loading(ui);
                return;
            }
            (details.eprocess.clone(), details.process_protection)
        };
        let current_raw = protection.unwrap_or(0);
        let mut choices: Vec<(u8, String)> = [
            (0x00u8, "None"),
            (0x12, "PP_Authenticode"),
            (0x22, "PP_CodeGen"),
            (0x32, "PP_Antimalware"),
            (0x42, "PP_Lsa"),
            (0x52, "PP_Windows"),
            (0x62, "PP_WinTcb"),
            (0x72, "PP_System"),
            (0x11, "PPL_Authenticode"),
            (0x21, "PPL_CodeGen"),
            (0x31, "PPL_Antimalware"),
            (0x41, "PPL_Lsa"),
            (0x51, "PPL_Windows"),
            (0x61, "PPL_WinTcb"),
            (0x71, "PPL_System"),
            (0x81, "PPL_App"),
        ]
        .into_iter()
        .map(|(raw, name)| (raw, format!("(0x{raw:02X}) {name}")))
        .collect();
        if !choices.iter().any(|(raw, _)| *raw == current_raw) {
            choices.insert(
                0,
                (
                    current_raw,
                    format!(
                        "(0x{current_raw:02X}) {}",
                        crate::windows::process::process_details::protection_level_label(
                            current_raw
                        )
                    ),
                ),
            );
        }
        let key = ("protection_target", pid);
        let mut selected = ui.local_mut(key, || current_raw, |value| *value);
        let mut modify = false;
        let mut refresh = false;
        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            ui.text("Protected Process Light (PPL)").font_semibold();
            ui.row().w_fill().gap(6).items_center().children(|ui| {
                ui.text("Protection:").w(90);
                ui.select(&mut selected, &choices).small().w(240);
                if ui.button(t!("modify_value")).small().clicked() {
                    modify = true;
                }
                if ui.button(t!("refresh")).small().clicked() {
                    refresh = true;
                }
            });
            ui.separator();
            ui.text("EPROCESS").font_semibold();
            let host = format!("prop{pid}-12");
            self.detail_table(ui, &host, &table, None, true);
        });
        ui.local_mut(key, || selected, |value| *value = selected);
        if refresh {
            log::debug!("Refresh process protection level");
            self.refresh_process_scope(pid, ProcessDetailsScope::PROTECTION);
        }
        if modify {
            log::debug!("Process protection modification requested");
            self.kernel_mode_action(
                crate::windows::kernel::driver_control::KernelAction::SetProcessProtection,
                crate::windows::kernel::driver_control::KernelActionTarget::ProcessProtection {
                    pid,
                    raw: selected as u8,
                },
            );
        }
    }

    fn security_properties_page(&mut self, ui: &mut Ui<'_>, pid: u32, level_idx: &mut usize) {
        self.ensure_process_scope(
            pid,
            ProcessDetailsScope::BASIC | ProcessDetailsScope::SECURITY,
        );
        let loading = self.proc_details.get(&pid).is_none_or(|details| {
            !details.has_loaded_scope(ProcessDetailsScope::BASIC | ProcessDetailsScope::SECURITY)
        });
        if loading {
            let groups = crate::domain::process_details::groups_table();
            let privileges = crate::domain::process_details::privileges_table();
            let mut split = ui.local(("security_split", pid), || 180.0_f32);
            ui.resizable(&mut split)
                .vertical()
                .size_second()
                .min(90.0)
                .min_rest(80.0)
                .first(|ui| {
                    let host = format!("prop{pid}-secgroups");
                    self.detail_table(ui, &host, &groups, Some("p_securityGroups".into()), false);
                })
                .second(|ui| {
                    let host = format!("prop{pid}-secprivs");
                    self.detail_table(ui, &host, &privileges, Some("p_security".into()), true);
                });
            ui.local_mut(
                ("security_split", pid),
                || 180.0_f32,
                |value| {
                    *value = split;
                },
            );
            return;
        }
        let Some(details) = self.proc_details.get(&pid) else {
            return;
        };
        let user = details.security_user.clone();
        let sid = details.security_sid.clone();
        let session = details.security_session.clone();
        let integrity = details.security_integrity.clone();
        let app_container = details.security_app_container.clone();
        let elevation_type = details.security_elevation_type.clone();
        let linked_token = details.security_linked_token.clone();
        let groups = localized_groups(&details.groups);
        let privileges = details.privileges.clone();
        let claims = details.claims.clone();
        if *level_idx >= INTEGRITY_LEVELS.len() {
            *level_idx = integrity_index(&integrity);
        }
        let mut run_as = false;
        let mut modify_integrity = false;
        ui.column().w_fill().gap(4).children(|ui| {
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.text(format!("{}:", t!("user")));
                ui.text(if user.is_empty() { "-" } else { &user })
                    .mono()
                    .selectable();
                ui.spacer();
                if ui.button(t!("run_as_user")).small().clicked() {
                    run_as = true;
                }
            });
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.text("SID:");
                ui.text(if sid.is_empty() { "-" } else { &sid })
                    .mono()
                    .selectable();
            });
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.text(format!("{}:", t!("session")));
                ui.text(if session.is_empty() { "-" } else { &session })
                    .selectable();
                ui.spacer();
                ui.text(format!("{}:", t!("integrity_level")));
                let levels: Vec<(usize, String)> = INTEGRITY_LEVELS
                    .iter()
                    .enumerate()
                    .map(|(index, (_, name))| (index, (*name).to_owned()))
                    .collect();
                ui.select(level_idx, &levels).small().w(120);
                if ui.button(t!("modify_2")).small().clicked() {
                    modify_integrity = true;
                }
            });
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.text(format!("{}:", t!("app_container")));
                ui.text(if app_container.is_empty() { "-" } else { &app_container })
                    .mono()
                    .selectable();
                ui.spacer();
                ui.text(format!("{}:", t!("elevation_type")));
                ui.text(if elevation_type.is_empty() { "-" } else { &elevation_type })
                    .selectable();
            });
            ui.row().w_fill().items_center().gap(6).children(|ui| {
                ui.text(format!("{}:", t!("linked_token")));
                ui.text(if linked_token.is_empty() { "-" } else { &linked_token })
                    .selectable();
            });
        });
        if run_as {
            let request = crate::application::shell::RunAsUserRequest::new(pid).with_origin(
                crate::application::operation::UiOrigin {
                    page: "process_properties",
                    entry: "run_as_user",
                },
            );
            if self.execute_user(Ok(request)).completed().is_some() {
                self.notify_toast(Some(ToastMessage::info(t!("run_as_user").to_string())));
            }
        }
        if modify_integrity {
            let rid = INTEGRITY_LEVELS
                .get(*level_idx)
                .map(|(rid, _)| *rid)
                .unwrap_or(0x2000);
            let request = crate::application::security::SetProcessIntegrityRequest::new(pid, rid)
                .with_origin(crate::application::operation::UiOrigin {
                    page: "process_properties",
                    entry: "security",
                });
            if self.execute_user(Ok(request)).completed().is_some() {
                self.refresh_process_scope(pid, ProcessDetailsScope::SECURITY);
                self.notify_toast(Some(ToastMessage::info(t!("integrity_changed").to_string())));
            }
        }
        let mut security_view = ui.local(("security_view", pid), || 0usize);
        if security_view > 2 {
            security_view = 0;
        }
        let views = vec![
            (0, t!("security_groups").to_string()),
            (1, t!("privileges").to_string()),
            (2, t!("token_claims").to_string()),
        ];
        crate::ui::classic_tabs(ui, &mut security_view, &views);
        match security_view {
            0 => {
                let host = format!("prop{pid}-secgroups");
                self.detail_table(ui, &host, &groups, Some("p_securityGroups".into()), false);
            }
            1 => {
                let host = format!("prop{pid}-secprivs");
                self.detail_table(ui, &host, &privileges, Some("p_security".into()), true);
            }
            _ => {
                let host = format!("prop{pid}-secclaims");
                self.detail_table(ui, &host, &claims, Some("p_securityGroups".into()), true);
            }
        }
        ui.local_mut(
            ("security_view", pid),
            || 0usize,
            |value| {
                *value = security_view;
            },
        );
    }

    pub fn render_inspector_details(&mut self, ui: &mut Ui<'_>, pid: u32, tab: usize) {
        let pid_changed = self.inspector_details_pid != Some(pid);
        let tab_changed = self.inspector_details_tab != Some(tab);
        if pid_changed || tab_changed {
            self.admin_hint.reset_latch();
            self.refresh_process_tab(pid, tab);
            self.inspector_details_pid = Some(pid);
            self.inspector_details_tab = Some(tab);
            if (pid_changed || tab == 7)
                && let Some(details) = self.proc_details.get(&pid)
            {
                self.inspector_sec_tab = integrity_index(&details.security_integrity);
            }
        }
        let mut sec_tab = self.inspector_sec_tab;
        self.render_property_tab(ui, pid, tab, &mut sec_tab);
        self.inspector_sec_tab = sec_tab;
    }

    pub fn thread_window(
        &mut self,
        ui: &mut Ui<'_>,
        pid: u32,
        tid: Option<u32>,
        tab: &mut usize,
        last_refreshed_tab: &mut Option<usize>,
    ) {
        let thread_tabs: Vec<(usize, String)> = ["基本信息", "TEB", "ETHREAD", "线程栈"]
            .iter()
            .enumerate()
            .map(|(index, label)| (index, tr(label).into_owned()))
            .collect();
        crate::ui::classic_tabs(ui, tab, &thread_tabs);
        if *last_refreshed_tab != Some(*tab) {
            *last_refreshed_tab = Some(*tab);
            // 线程基本信息/TEB/ETHREAD/线程栈由同一次采集得到，切换时一起刷新。
            self.refresh_process_scope(pid, ProcessDetailsScope::THREADS);
        }
        self.ensure_process_scope(pid, ProcessDetailsScope::THREADS);
        let loading_host = format!("thread{pid}-{}-{tab}", tid.unwrap_or(0));
        let loading_menu = match *tab {
            1 | 2 => Some("thread_teb".to_owned()),
            3 => Some("thread_stack".to_owned()),
            _ => Some("thread_basic".to_owned()),
        };
        if *tab == 3 {
            let target = {
                let Some(details) = self.proc_details.get(&pid) else {
                    let table = thread_loading_table(*tab);
                    self.detail_table(ui, &loading_host, &table, loading_menu, true);
                    return;
                };
                if !details.has_loaded_scope(ProcessDetailsScope::THREADS) {
                    let table = thread_loading_table(*tab);
                    self.detail_table(ui, &loading_host, &table, loading_menu, true);
                    return;
                }
                tid.and_then(|tid| details.thread_details.iter().find(|d| d.tid == tid))
                    .or_else(|| details.thread_details.first())
                    .map(|thread| (thread.tid, !thread.stack_symbols_auto_attempted))
            };
            if let Some((thread_tid, true)) = target {
                self.load_thread_stack_symbols_from_cache(pid, thread_tid);
            }
        }
        let selected = {
            let Some(details) = self.proc_details.get(&pid) else {
                let table = thread_loading_table(*tab);
                self.detail_table(ui, &loading_host, &table, loading_menu, true);
                return;
            };
            if !details.has_loaded_scope(ProcessDetailsScope::THREADS) {
                let table = thread_loading_table(*tab);
                self.detail_table(ui, &loading_host, &table, loading_menu, true);
                return;
            }
            tid.and_then(|tid| details.thread_details.iter().find(|d| d.tid == tid))
                .or_else(|| details.thread_details.first())
                .map(|thread| {
                    let mut table = thread.table_for_tab(*tab).clone();
                    if *tab == 3 && self.thread_hide_system_module {
                        let mut rows = Vec::new();
                        let mut classes = Vec::new();
                        let mut depths = Vec::new();
                        for (index, row) in table.rows.iter().enumerate() {
                            let class = table.row_classes.get(index).cloned().flatten();
                            if row_class_has(class.as_deref(), "row-yellow") {
                                rows.push(row.clone());
                                classes.push(class);
                                depths.push(table.depths.get(index).copied().unwrap_or(0));
                            }
                        }
                        table.rows = rows;
                        table.row_classes = classes;
                        table.depths = depths;
                    }
                    (thread.tid, table)
                })
        };
        ui.separator();
        let Some((thread_tid, table)) = selected else {
            if *tab == 3 {
                let table = thread_loading_table(*tab);
                self.detail_table(ui, &loading_host, &table, loading_menu, true);
            } else {
                ui.column()
                    .w_fill()
                    .h_fill()
                    .items_center()
                    .justify_center()
                    .children(|ui| {
                        ui.text(t!("thread_information_not_found_process_may_03e32356"))
                            .muted();
                    });
            }
            return;
        };
        let host = format!("thread{pid}-{thread_tid}-{tab}");
        let menu = match *tab {
            1 | 2 => Some("thread_teb".to_owned()),
            3 => Some("thread_stack".to_owned()),
            _ => Some("thread_basic".to_owned()),
        };
        self.detail_table(ui, &host, &table, menu, true);
    }
}
