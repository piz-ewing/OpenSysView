//! ETW 实时监控采集（基于 etw-rs）。
//!
//! 通过 Microsoft-Windows-Kernel-Process / Kernel-File / Kernel-Registry /
//! Kernel-Network 四个内核清单 provider 采集系统级事件，解析后经有界通道送往 UI 线程。

use crate::application::error::BackendError;
use arc_swap::ArcSwap;
use cpui::t;
use etw::processing_context::ProcessingContext;
use etw::{EnableProperty, EventIdFilter, Guid, ProviderFilter, RawEvent, Trace};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, OnceLock};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::Storage::FileSystem::FileTimeToLocalFileTime;
use windows_sys::Win32::System::Time::FileTimeToSystemTime;

const SESSION_PREFIX: &str = "OpenSysView-EtwMonitor";
const EVENT_QUEUE_CAPACITY: usize = 8192;
use windows_sys::Win32::System::Diagnostics::Etw::TRACE_LEVEL_VERBOSE;

const KERNEL_PROCESS_GUID: Guid = Guid::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);
const KERNEL_FILE_GUID: Guid = Guid::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const KERNEL_REGISTRY_GUID: Guid = Guid::from_u128(0x70eb4f03_c1de_4f73_a051_33d13d5413bd);
const KERNEL_NETWORK_GUID: Guid = Guid::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EtwCategory {
    Process,
    File,
    Registry,
    Network,
}

impl EtwCategory {
    pub const ALL: [Self; 4] = [Self::Process, Self::File, Self::Registry, Self::Network];

    pub const fn index(self) -> usize {
        match self {
            Self::Process => 0,
            Self::File => 1,
            Self::Registry => 2,
            Self::Network => 3,
        }
    }

    const fn provider_guid(self) -> Guid {
        match self {
            Self::Process => KERNEL_PROCESS_GUID,
            Self::File => KERNEL_FILE_GUID,
            Self::Registry => KERNEL_REGISTRY_GUID,
            Self::Network => KERNEL_NETWORK_GUID,
        }
    }

    fn from_provider(guid: Guid) -> Option<Self> {
        if guid == KERNEL_PROCESS_GUID {
            Some(Self::Process)
        } else if guid == KERNEL_FILE_GUID {
            Some(Self::File)
        } else if guid == KERNEL_REGISTRY_GUID {
            Some(Self::Registry)
        } else if guid == KERNEL_NETWORK_GUID {
            Some(Self::Network)
        } else {
            None
        }
    }
}

pub(crate) fn category_label(category: EtwCategory) -> String {
    match category {
        EtwCategory::Process => t!("process").to_string(),
        EtwCategory::File => t!("file").to_string(),
        EtwCategory::Registry => t!("registry").to_string(),
        EtwCategory::Network => t!("network").to_string(),
    }
}

#[derive(Clone, Debug)]
pub struct EtwMonitorEvent {
    pub time: String,
    pub full_time: String,
    pub category: EtwCategory,
    pub event: String,
    pub pid: u32,
    pub thread_id: u32,
    pub ppid: u32,
    pub process: String,
    pub process_path: String,
    pub command_line: String,
    pub target: String,
    pub details: String,
    pub properties: Vec<(String, String)>,
    pub provider: String,
    pub provider_guid: String,
    pub event_id: u16,
    pub opcode: u8,
    pub version: u8,
    pub stack: Vec<u64>,
}

/// 采集端过滤规则（由 App 的 MonitorRule 转换而来）。
#[derive(Clone, Debug, Default)]
pub struct EtwFilterRule {
    pub field: String,
    pub condition: String,
    pub value: String,
    pub action: String,
    pub logic: String,
}

pub enum EtwMonitorStatus {
    Started(Vec<String>),
    Error(String),
    Stopped,
}

enum EtwCommand {
    Stop,
    UpdateRules(Vec<EtwFilterRule>),
}

pub struct EtwMonitorSession {
    control_tx: Sender<EtwCommand>,
    pub events_rx: Receiver<EtwMonitorEvent>,
    pub status_rx: Receiver<EtwMonitorStatus>,
    dropped: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl EtwMonitorSession {
    pub fn dropped_events(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    pub fn set_rules(&self, rules: Vec<EtwFilterRule>) {
        let _ = self.control_tx.send(EtwCommand::UpdateRules(rules));
    }

    fn shutdown(&mut self) {
        let _ = self.control_tx.send(EtwCommand::Stop);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }

    pub fn stop(mut self) {
        self.shutdown();
    }
}

impl Drop for EtwMonitorSession {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub fn start_monitor(
    categories: [bool; 4],
    rules: Vec<EtwFilterRule>,
    capture_stack: bool,
) -> Result<EtwMonitorSession, BackendError> {
    start_monitor_named(categories, rules, capture_stack, None)
}

pub fn start_monitor_named(
    categories: [bool; 4],
    rules: Vec<EtwFilterRule>,
    capture_stack: bool,
    session_suffix: Option<&str>,
) -> Result<EtwMonitorSession, BackendError> {
    let session_suffix = session_suffix.map(str::to_owned);
    let (event_tx, events_rx) = mpsc::sync_channel(EVENT_QUEUE_CAPACITY);
    let (status_tx, status_rx) = mpsc::channel();
    let (control_tx, control_rx) = mpsc::channel();
    let dropped = Arc::new(AtomicU64::new(0));
    let collector_dropped = Arc::clone(&dropped);
    let handle = std::thread::Builder::new()
        .name("opensysview-etw-monitor".into())
        .spawn(move || {
            run_collector(
                categories,
                rules,
                capture_stack,
                collector_dropped,
                event_tx,
                status_tx,
                control_rx,
                session_suffix,
            )
        })
        .map_err(|error| BackendError::other(error.to_string()))?;
    Ok(EtwMonitorSession {
        control_tx,
        events_rx,
        status_rx,
        dropped,
        handle: Some(handle),
    })
}

fn enable_provider_with_stack(
    trace: &mut Trace,
    category: EtwCategory,
    capture_stack: bool,
) -> Result<(), BackendError> {
    let ids = supported_event_ids(category);
    let enable = |trace: &mut Trace, property: u32| {
        let filter = ProviderFilter::new().event_ids(EventIdFilter::include(ids));
        match trace.enable_provider_ex(
            category.provider_guid(),
            TRACE_LEVEL_VERBOSE,
            u64::MAX,
            property,
            Some(filter),
        ) {
            Ok(()) => Ok(()),
            Err(error) => {
                // 个别系统不支持内核 provider 事件 ID 过滤时仍继续监控，
                // 回调入口的 is_supported_event 也会丢弃未提供的事件。
                log::debug!(
                    "ETW {} provider 事件 ID 过滤启用失败，降级为回调过滤：{error}",
                    category_label(category)
                );
                trace
                    .enable_provider_ex(
                        category.provider_guid(),
                        TRACE_LEVEL_VERBOSE,
                        u64::MAX,
                        property,
                        None,
                    )
                    .map_err(|error| BackendError::other(error.to_string()))
            }
        }
    };
    if !capture_stack {
        return enable(trace, 0);
    }
    match enable(trace, EnableProperty::STACK_TRACE) {
        Ok(()) => Ok(()),
        Err(stack_error) => match enable(trace, 0) {
            Ok(()) => {
                log::debug!(
                    "ETW {} provider 不支持栈回溯，已降级启用：{stack_error}",
                    category_label(category)
                );
                Ok(())
            }
            Err(error) => Err(error),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn run_collector(
    categories: [bool; 4],
    rules: Vec<EtwFilterRule>,
    capture_stack: bool,
    dropped: Arc<AtomicU64>,
    event_tx: SyncSender<EtwMonitorEvent>,
    status_tx: Sender<EtwMonitorStatus>,
    control_rx: Receiver<EtwCommand>,
    session_suffix: Option<String>,
) {
    let shared_rules = Arc::new(ArcSwap::from_pointee(CompiledRules::compile(&rules)));
    let (mut trace, warnings) = match create_trace(
        categories,
        capture_stack,
        dropped,
        event_tx,
        shared_rules.clone(),
        session_suffix,
    ) {
        Ok(value) => value,
        Err(error) => {
            let _ = status_tx.send(EtwMonitorStatus::Error(error.to_string()));
            return;
        }
    };
    let _ = status_tx.send(EtwMonitorStatus::Started(warnings));
    loop {
        match control_rx.recv() {
            Ok(EtwCommand::Stop) | Err(_) => break,
            Ok(EtwCommand::UpdateRules(next_rules)) => {
                shared_rules.store(Arc::new(CompiledRules::compile(&next_rules)));
            }
        }
    }
    if let Err(error) = trace.stop() {
        log::warn!("ETW 监控停止失败：{error}");
    }
    let _ = status_tx.send(EtwMonitorStatus::Stopped);
}

fn create_trace(
    categories: [bool; 4],
    capture_stack: bool,
    dropped: Arc<AtomicU64>,
    event_tx: SyncSender<EtwMonitorEvent>,
    shared_rules: Arc<ArcSwap<CompiledRules>>,
    session_suffix: Option<String>,
) -> Result<(Trace, Vec<String>), BackendError> {
    let session_name = match session_suffix.filter(|suffix| !suffix.trim().is_empty()) {
        Some(suffix) => format!("{SESSION_PREFIX}-{}-{}", std::process::id(), suffix.trim()),
        None => format!("{SESSION_PREFIX}-{}", std::process::id()),
    };
    let mut trace =
        Trace::new(&session_name).map_err(|error| BackendError::other(error.to_string()))?;
    let _ = trace
        .set_buffer_size(256)
        .set_minimum_buffers(8)
        .set_maximum_buffers(64)
        .set_flush_timer(1);
    let mut cache = ProcessCache::new();
    trace.set_event_callback(
        move |event: &RawEvent, context: &mut ProcessingContext| -> etw::Result<()> {
            // 回调路径只做解析/过滤/入队：不写日志、不查进程、不做 UI 更新，也不直接调用
            // 任何会再次进入 ETW 回调的同步操作；进程元数据查询由独立后台线程完成，避免递归触发。
            let rules = shared_rules.load();
            if let Some(parsed) = parse_event(event, context, &mut cache, &rules)
                && rules.allows(&parsed)
                && event_tx.try_send(parsed).is_err()
            {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        },
    );
    trace
        .start()
        .map_err(|error| BackendError::other(error.to_string()))?;
    let mut warnings = Vec::new();
    let mut enabled_any = false;
    for category in EtwCategory::ALL {
        if !categories[category.index()] {
            continue;
        }
        match enable_provider_with_stack(&mut trace, category, capture_stack) {
            Ok(()) => enabled_any = true,
            Err(error) => {
                let message = format!("{}: {error}", category_label(category));
                log::warn!("ETW 监控启用失败：{message}");
                warnings.push(message);
            }
        }
    }
    if !enabled_any {
        return Err(BackendError::other(if warnings.is_empty() {
            "no ETW provider enabled".to_string()
        } else {
            warnings.join("; ")
        }));
    }
    trace
        .start_processing_thread()
        .map_err(|error| BackendError::other(error.to_string()))?;
    Ok((trace, warnings))
}

const MAX_PROCESS_CACHE_ENTRIES: usize = 4096;
const MAX_MONITOR_PROPERTIES: usize = 64;
const MAX_MONITOR_PROPERTY_BYTES: usize = 32 * 1024;
const PROCESS_META_QUEUE: usize = 256;

#[derive(Clone, Default)]
struct ProcessCacheEntry {
    name: String,
    path: String,
    command_line: String,
    ppid: u32,
    meta_loaded: bool,
    last_seen: u64,
}

struct ProcessMetaResult {
    pid: u32,
    path: String,
    command_line: String,
}

struct ProcessCache {
    entries: HashMap<u32, ProcessCacheEntry>,
    meta_tx: SyncSender<u32>,
    meta_rx: Receiver<ProcessMetaResult>,
    pending_meta: HashSet<u32>,
    device_map: std::sync::Arc<Vec<(String, String)>>,
    clock: u64,
}

impl ProcessCache {
    fn new() -> Self {
        let (meta_tx, request_rx) = mpsc::sync_channel::<u32>(PROCESS_META_QUEUE);
        let (result_tx, meta_rx) = mpsc::channel::<ProcessMetaResult>();
        let _ = std::thread::Builder::new()
            .name("opensysview-etw-process-meta".into())
            .spawn(move || {
                while let Ok(pid) = request_rx.recv() {
                    let path =
                        crate::windows::process::process_ops::process_path(pid).unwrap_or_default();
                    let command_line =
                        crate::windows::process::process_ops::process_command_line(pid)
                            .unwrap_or_default();
                    if result_tx
                        .send(ProcessMetaResult {
                            pid,
                            path,
                            command_line,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
            });
        let mut entries = HashMap::new();
        if let Ok(processes) = crate::windows::process::process::snapshot_processes() {
            for (pid, ppid, name) in processes {
                entries.insert(
                    pid,
                    ProcessCacheEntry {
                        name,
                        ppid,
                        ..Default::default()
                    },
                );
            }
        }
        entries.entry(0).or_insert_with(|| ProcessCacheEntry {
            name: "System Idle Process".to_string(),
            ..Default::default()
        });
        entries.entry(4).or_insert_with(|| ProcessCacheEntry {
            name: "System".to_string(),
            ..Default::default()
        });
        Self {
            entries,
            meta_tx,
            meta_rx,
            pending_meta: HashSet::new(),
            device_map: crate::windows::process::process_details::dos_device_map(),
            clock: 0,
        }
    }

    /// 将 ETW 常见的 NT 设备路径（\\Device\\HarddiskVolumeX、\\??\\、\\SystemRoot\\）
    /// 归一化为资源管理器可识别的 DOS 路径。
    fn normalize_event_path(&self, path: &str) -> String {
        let trimmed = path.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        if let Some(rest) = trimmed.strip_prefix(r"\??\") {
            let resolved = crate::windows::process::process_details::nt_to_dos_path(
                rest,
                self.device_map.as_slice(),
            );
            return if resolved == rest {
                rest.to_owned()
            } else {
                resolved
            };
        }
        if trimmed.starts_with(r"\Device\") {
            return crate::windows::process::process_details::nt_to_dos_path(
                trimmed,
                self.device_map.as_slice(),
            );
        }
        if let Some(rest) = trimmed.strip_prefix(r"\SystemRoot\") {
            if let Ok(system_root) = std::env::var("SystemRoot") {
                return format!("{system_root}\\{rest}");
            }
        }
        trimmed.to_owned()
    }

    fn tick(&mut self) {
        self.clock = self.clock.wrapping_add(1);
        if self.clock % 256 == 0 {
            self.evict_overflow();
        }
    }

    fn evict_overflow(&mut self) {
        if self.entries.len() <= MAX_PROCESS_CACHE_ENTRIES {
            return;
        }
        let excess = self.entries.len() - MAX_PROCESS_CACHE_ENTRIES;
        let mut order: Vec<(u64, u32)> = self
            .entries
            .iter()
            .map(|(pid, entry)| (entry.last_seen, *pid))
            .collect();
        order.sort_unstable();
        for (_, pid) in order.into_iter().take(excess) {
            self.entries.remove(&pid);
            self.pending_meta.remove(&pid);
        }
    }

    fn apply_meta_results(&mut self) {
        while let Ok(result) = self.meta_rx.try_recv() {
            self.pending_meta.remove(&result.pid);
            let Some(entry) = self.entries.get_mut(&result.pid) else {
                continue;
            };
            entry.meta_loaded = true;
            if !result.path.is_empty() {
                if entry.name.is_empty() || entry.name.starts_with("(PID ") {
                    entry.name = file_name(&result.path);
                }
                entry.path = result.path;
            }
            if !result.command_line.is_empty() || entry.command_line.is_empty() {
                entry.command_line = result.command_line;
            }
        }
    }

    fn request_meta(&mut self, pid: u32) {
        if !self.pending_meta.insert(pid) {
            return;
        }
        if self.meta_tx.try_send(pid).is_err() {
            self.pending_meta.remove(&pid);
        }
    }

    fn reset_process(
        &mut self,
        pid: u32,
        name: String,
        path: String,
        ppid: u32,
        command_line: String,
    ) {
        self.pending_meta.remove(&pid);
        let meta_loaded = !path.is_empty() && !command_line.is_empty();
        self.entries.insert(
            pid,
            ProcessCacheEntry {
                name,
                path,
                command_line,
                ppid,
                meta_loaded,
                last_seen: self.clock,
            },
        );
    }

    fn remove_process(&mut self, pid: u32) {
        self.entries.remove(&pid);
        self.pending_meta.remove(&pid);
    }

    fn update_from_image(&mut self, pid: u32, image: &str) -> String {
        let name = file_name(image);
        let entry = self.entries.entry(pid).or_default();
        entry.name = name.clone();
        entry.path = image.to_owned();
        entry.last_seen = self.clock;
        name
    }

    fn resolve_meta(&mut self, pid: u32) -> ProcessCacheEntry {
        self.apply_meta_results();
        let needs_request = {
            let entry = self.entries.entry(pid).or_default();
            entry.last_seen = self.clock;
            !entry.meta_loaded
                && !self.pending_meta.contains(&pid)
                && (entry.path.is_empty() || entry.command_line.is_empty())
        };
        if needs_request {
            self.request_meta(pid);
        }
        let entry = self.entries.entry(pid).or_default();
        if entry.name.is_empty() && !entry.path.is_empty() {
            entry.name = file_name(&entry.path);
        }
        if entry.name.is_empty() {
            entry.name = format!("(PID {pid})");
        }
        entry.clone()
    }

    fn resolve_name(&mut self, pid: u32) -> String {
        self.resolve_meta(pid).name
    }

    fn resolve_path(&mut self, pid: u32) -> String {
        self.resolve_meta(pid).path
    }
}

fn is_key_property_name(name: &str) -> bool {
    const KEY_NAMES: &[&str] = &[
        "ProcessID",
        "ProcessId",
        "Process ID",
        "PID",
        "Pid",
        "IssuingProcessId",
        "OwningProcessId",
        "ParentId",
        "ParentProcessId",
        "ParentProcessID",
        "PPID",
        "ImageName",
        "ImageFileName",
        "FileName",
        "ProcessName",
        "ProcessPath",
        "CommandLine",
        "OpenPath",
        "FilePath",
        "Path",
        "ObjectName",
        "TargetName",
        "RelativeName",
        "KeyName",
        "KeyPath",
        "ValueName",
        "saddr",
        "saddr_v6",
        "saddrv4",
        "saddrv6",
        "SourceAddress",
        "LocalAddress",
        "src",
        "sport",
        "SourcePort",
        "LocalPort",
        "srcport",
        "daddr",
        "daddr_v6",
        "daddrv4",
        "daddrv6",
        "DestinationAddress",
        "RemoteAddress",
        "dst",
        "dport",
        "DestinationPort",
        "RemotePort",
        "dstport",
        "TransferSize",
        "PayloadSize",
    ];
    KEY_NAMES.iter().any(|key| name.eq_ignore_ascii_case(key))
}

fn file_name(path: &str) -> String {
    let trimmed = path.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_owned()
}

fn parse_event(
    event: &RawEvent,
    context: &mut ProcessingContext,
    cache: &mut ProcessCache,
    rules: &CompiledRules,
) -> Option<EtwMonitorEvent> {
    let category = EtwCategory::from_provider(event.provider_guid())?;
    if !is_supported_event(category, event.id()) {
        return None;
    }
    let (event_name, task_name, opcode_name) = {
        let schema = context.get_or_lookup(event).ok()?;
        (
            schema.event_name(),
            schema.task_name(),
            schema.opcode_name(),
        )
    };
    if category == EtwCategory::Process
        && is_rundown_process_event(
            event.id(),
            event_name.as_deref(),
            task_name.as_deref(),
            opcode_name.as_deref(),
        )
    {
        return None;
    }
    let label = friendly_event_name(
        category,
        task_name.as_deref(),
        opcode_name.as_deref(),
        event.opcode(),
        event.id(),
    );
    cache.tick();
    let raw_items = {
        let mut parser = context.parser(event).ok()?;
        match parser.named_properties() {
            Ok(items) => items,
            Err(_) => Vec::new(),
        }
    };
    let mut consumed = vec![false; raw_items.len()];
    let mut props: Vec<(String, String)> = Vec::new();
    let mut property_bytes = 0usize;
    for (index, (name, prop)) in raw_items.iter().enumerate() {
        if prop.is_struct() || !is_key_property_name(name) {
            continue;
        }
        let value = prop.to_string();
        if props.len() >= MAX_MONITOR_PROPERTIES
            || property_bytes.saturating_add(value.len()) > MAX_MONITOR_PROPERTY_BYTES
        {
            continue;
        }
        property_bytes += value.len();
        props.push((name.clone(), value));
        consumed[index] = true;
    }
    let payload_pid = take_prop(
        &mut props,
        &[
            "ProcessID",
            "ProcessId",
            "Process ID",
            "PID",
            "Pid",
            "IssuingProcessId",
            "OwningProcessId",
        ],
    )
    .and_then(|value| value.parse::<u32>().ok());
    let pid = payload_pid.unwrap_or_else(|| event.process_id());
    let payload_ppid = take_prop(
        &mut props,
        &["ParentProcessId", "ParentProcessID", "ParentId", "PPID"],
    )
    .and_then(|value| value.parse::<u32>().ok());
    let command_line_prop = take_prop(&mut props, &["CommandLine"]);
    let image_prop: Option<String>;
    let (process_name, target) = match category {
        EtwCategory::Process => {
            image_prop = take_prop(
                &mut props,
                &[
                    "ImageName",
                    "ImageFileName",
                    "ProcessPath",
                    "FileName",
                    "ProcessName",
                ],
            )
            .map(|path| cache.normalize_event_path(&path));
            if let Some(path) = image_prop.as_deref().filter(|path| !path.is_empty()) {
                (file_name(path), path.to_owned())
            } else {
                (cache.resolve_name(pid), cache.resolve_path(pid))
            }
        }
        EtwCategory::File => {
            let file_path = take_prop(
                &mut props,
                &[
                    "OpenPath",
                    "FilePath",
                    "Path",
                    "ObjectName",
                    "FileName",
                    "TargetName",
                ],
            )
            .or_else(|| take_path_like_prop(&mut props))
            .map(|path| cache.normalize_event_path(&path));
            image_prop = None;
            (cache.resolve_name(pid), file_path.unwrap_or_default())
        }
        EtwCategory::Registry => {
            let key = take_prop(
                &mut props,
                &["KeyName", "KeyPath", "RelativeName", "Path", "ValueName"],
            )
            .or_else(|| take_path_like_prop(&mut props));
            image_prop = None;
            (cache.resolve_name(pid), key.unwrap_or_default())
        }
        EtwCategory::Network => {
            let source_addr = take_prop(
                &mut props,
                &[
                    "saddr",
                    "saddr_v6",
                    "saddrv4",
                    "saddrv6",
                    "SourceAddress",
                    "LocalAddress",
                    "src",
                ],
            );
            let source_port =
                take_prop(&mut props, &["sport", "SourcePort", "LocalPort", "srcport"]);
            let dest_addr = take_prop(
                &mut props,
                &[
                    "daddr",
                    "daddr_v6",
                    "daddrv4",
                    "daddrv6",
                    "DestinationAddress",
                    "RemoteAddress",
                    "dst",
                ],
            );
            let dest_port = take_prop(
                &mut props,
                &["dport", "DestinationPort", "RemotePort", "dstport"],
            );
            image_prop = None;
            (
                cache.resolve_name(pid),
                format_network_target(
                    source_addr.as_deref(),
                    source_port.as_deref(),
                    dest_addr.as_deref(),
                    dest_port.as_deref(),
                ),
            )
        }
    };
    if rules.definitely_excludes_cheap(category, &label, pid, &process_name, &target) {
        return None;
    }
    let mut skipped = 0usize;
    for (index, (name, prop)) in raw_items.iter().enumerate() {
        if consumed[index] || prop.is_struct() {
            continue;
        }
        let value = prop.to_string();
        if props.len() >= MAX_MONITOR_PROPERTIES
            || property_bytes.saturating_add(value.len()) > MAX_MONITOR_PROPERTY_BYTES
        {
            skipped += 1;
            continue;
        }
        property_bytes += value.len();
        props.push((name.clone(), value));
    }
    let mut display_props: Vec<(String, String)> = props
        .into_iter()
        .map(|(name, value)| (friendly_property_name(&name), value))
        .collect();
    display_props.sort_by_cached_key(|(name, _)| (name.to_ascii_lowercase(), name.clone()));
    if skipped > 0 && display_props.len() < MAX_MONITOR_PROPERTIES {
        display_props.push(("...".into(), format!("+{skipped}")));
    }
    let details = remaining_details(&display_props);
    let process_start = category == EtwCategory::Process && label == "Process/Start";
    let process_exit = category == EtwCategory::Process && label == "Process/Stop";
    let process = if category == EtwCategory::Process {
        if process_start {
            let path = image_prop.clone().unwrap_or_default();
            let name = if path.is_empty() {
                String::new()
            } else {
                file_name(&path)
            };
            cache.reset_process(
                pid,
                name.clone(),
                path,
                payload_ppid.unwrap_or(0),
                command_line_prop.clone().unwrap_or_default(),
            );
            if name.is_empty() {
                cache.resolve_name(pid)
            } else {
                name
            }
        } else {
            if let Some(path) = image_prop.as_deref().filter(|path| !path.is_empty()) {
                cache.update_from_image(pid, path);
            }
            cache.resolve_name(pid)
        }
    } else {
        process_name
    };
    let target = if category == EtwCategory::Process {
        image_prop
            .clone()
            .filter(|path| !path.is_empty())
            .unwrap_or_else(|| cache.resolve_path(pid))
    } else {
        target
    };
    let meta = cache.resolve_meta(pid);
    if process_exit {
        cache.remove_process(pid);
    }
    let stack = event
        .stack_trace()
        .map(|trace| trace.addresses())
        .unwrap_or_default();
    let provider_guid = event.provider_guid().to_string();
    let provider = match category {
        EtwCategory::Process => "Microsoft-Windows-Kernel-Process",
        EtwCategory::File => "Microsoft-Windows-Kernel-File",
        EtwCategory::Registry => "Microsoft-Windows-Kernel-Registry",
        EtwCategory::Network => "Microsoft-Windows-Kernel-Network",
    }
    .to_owned();
    let ticks = event.timestamp().as_ticks();
    let (time, full_time) = format_event_times(ticks);
    Some(EtwMonitorEvent {
        time,
        full_time,
        category,
        event: label,
        pid,
        thread_id: event.thread_id(),
        ppid: payload_ppid.unwrap_or(meta.ppid),
        process,
        process_path: meta.path,
        command_line: meta.command_line,
        target,
        details,
        properties: display_props
            .into_iter()
            .take(MAX_MONITOR_PROPERTIES)
            .collect(),
        provider,
        provider_guid,
        event_id: event.id(),
        opcode: event.opcode(),
        version: event.version(),
        stack,
    })
}

fn friendly_property_name(name: &str) -> String {
    match name {
        "ExtraInformation" => "ExtraInfo".to_owned(),
        "Irp" => "IrpPtr".to_owned(),
        "IssuingThreadId" | "ThreadId" => "TTID".to_owned(),
        other => other.to_owned(),
    }
}

fn standard_opcode_name(opcode: u8) -> &'static str {
    match opcode {
        0 => "Info",
        1 => "Start",
        2 => "Stop",
        3 => "DCStart",
        4 => "DCStop",
        5 => "Extension",
        6 => "Reply",
        _ => "",
    }
}

const PROCESS_EVENT_IDS: &[u16] = &[1, 2, 3, 4, 5, 6];
const FILE_EVENT_IDS: &[u16] = &[
    10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33,
    34,
];
const REGISTRY_EVENT_IDS: &[u16] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
const NETWORK_EVENT_IDS: &[u16] = &[
    10, 11, 12, 13, 14, 15, 16, 17, 18, 26, 27, 28, 29, 30, 31, 32, 34, 42, 43, 49, 58, 59,
];

fn supported_event_ids(category: EtwCategory) -> &'static [u16] {
    match category {
        EtwCategory::Process => PROCESS_EVENT_IDS,
        EtwCategory::File => FILE_EVENT_IDS,
        EtwCategory::Registry => REGISTRY_EVENT_IDS,
        EtwCategory::Network => NETWORK_EVENT_IDS,
    }
}

/// 只采集 OpenSysView 提供的事件；其余内核事件在 ETW 过滤器和回调入口都会被丢弃。
fn is_supported_event(category: EtwCategory, event_id: u16) -> bool {
    supported_event_ids(category).contains(&event_id)
}

fn process_event_name(event_id: u16) -> Option<&'static str> {
    Some(match event_id {
        1 => "Process/Start",
        2 => "Process/Stop",
        3 => "Thread/Start",
        4 => "Thread/Stop",
        5 => "Image/Load",
        6 => "Image/Unload",
        _ => return None,
    })
}

fn file_event_name(event_id: u16) -> Option<&'static str> {
    Some(match event_id {
        10 => "FileIo/NameCreate",
        11 => "FileIo/NameDelete",
        12 => "FileIo/Create",
        13 => "FileIo/Cleanup",
        14 => "FileIo/Close",
        15 => "FileIo/Read",
        16 => "FileIo/Write",
        17 => "FileIo/SetInfo",
        18 => "FileIo/SetDelete",
        19 | 29 => "FileIo/Rename",
        20 => "FileIo/DirEnum",
        21 => "FileIo/Flush",
        22 => "FileIo/QueryInfo",
        23 => "FileIo/Fsctl",
        24 => "FileIo/OperationEnd",
        25 => "FileIo/DirNotify",
        26 => "FileIo/DeletePath",
        27 => "FileIo/RenamePath",
        28 => "FileIo/SetLinkPath",
        30 => "FileIo/CreateNewFile",
        31 => "FileIo/SetSecurity",
        32 => "FileIo/QuerySecurity",
        33 => "FileIo/SetEA",
        34 => "FileIo/QueryEA",
        _ => return None,
    })
}

fn registry_event_name(event_id: u16) -> Option<&'static str> {
    Some(match event_id {
        1 => "CreateKey",
        2 => "OpenKey",
        3 => "DeleteKey",
        4 => "QueryKey",
        5 => "SetValueKey",
        6 => "DeleteValueKey",
        7 => "QueryValueKey",
        8 => "EnumerateKey",
        9 => "EnumerateValueKey",
        10 => "QueryMultipleValueKey",
        11 => "SetInformationKey",
        12 => "FlushKey",
        13 => "CloseKey",
        14 => "QuerySecurityKey",
        15 => "SetSecurityKey",
        _ => return None,
    })
}

fn normalize_task_tail(task: &str, opcode: u8) -> String {
    let tail = task
        .trim_start_matches("Process")
        .trim_start_matches("Thread")
        .trim_start_matches("Image")
        .trim_start_matches("Job")
        .trim_start_matches("ServerSilo")
        .trim_start_matches("Ps")
        .trim_start_matches("KERNEL_NETWORK_TASK_");
    if tail.is_empty() {
        return match opcode {
            1 => "Start".to_owned(),
            2 => "Stop".to_owned(),
            _ => "Info".to_owned(),
        };
    }
    tail.to_owned()
}

fn network_event_name(task_name: &str, opcode_name: &str, event_id: u16) -> String {
    let proto = if task_name.to_ascii_uppercase().contains("UDP")
        || matches!(event_id, 42 | 43 | 49 | 58 | 59)
    {
        "Udp"
    } else {
        "Tcp"
    };
    let lower = opcode_name.trim().to_ascii_lowercase();
    let action = if lower.contains("sent") || lower.contains("send") {
        Some("Send")
    } else if lower.contains("received") || lower.contains("receive") {
        Some("Receive")
    } else if lower.contains("disconnect") {
        Some("Disconnect")
    } else if lower.contains("reconnect") {
        Some("Reconnect")
    } else if lower.contains("connection accepted") || lower.contains("accept") {
        Some("Accept")
    } else if lower.contains("retransmit") {
        Some("Retransmit")
    } else if lower.contains("failed") {
        Some("ConnectFailed")
    } else if lower.contains("copied data") {
        Some("CopyData")
    } else if lower.contains("connect") {
        Some("Connect")
    } else {
        None
    };
    if let Some(action) = action {
        return format!("Network/{proto}{action}");
    }
    let by_id = match event_id {
        10 | 26 | 42 | 58 => Some("Send"),
        11 | 27 | 43 | 59 => Some("Receive"),
        12 | 28 => Some("Connect"),
        13 | 29 => Some("Disconnect"),
        14 | 30 => Some("Retransmit"),
        15 | 31 => Some("Accept"),
        16 | 32 => Some("Reconnect"),
        17 | 49 => Some("ConnectFailed"),
        18 | 34 => Some("CopyData"),
        _ => None,
    };
    match by_id {
        Some(action) => format!("Network/{proto}{action}"),
        None => format!("Network/{proto}Event{event_id}"),
    }
}

fn friendly_event_name(
    category: EtwCategory,
    task_name: Option<&str>,
    opcode_name: Option<&str>,
    opcode: u8,
    event_id: u16,
) -> String {
    let task = task_name.unwrap_or("").trim();
    let opcode_text = opcode_name.unwrap_or("").trim();
    match category {
        EtwCategory::Network => network_event_name(task, opcode_text, event_id),
        EtwCategory::Process => {
            if let Some(name) = process_event_name(event_id) {
                return name.to_owned();
            }
            if !task.is_empty() {
                return format!("Process/{}", normalize_task_tail(task, opcode));
            }
            format!("Process/{}", standard_opcode_name(opcode))
        }
        EtwCategory::File => {
            if let Some(name) = file_event_name(event_id) {
                return name.to_owned();
            }
            if !task.is_empty() {
                return format!("FileIo/{}", normalize_task_tail(task, opcode));
            }
            format!("FileIo/{}", standard_opcode_name(opcode))
        }
        EtwCategory::Registry => {
            if let Some(name) = registry_event_name(event_id) {
                return format!("Registry/{name}");
            }
            if !opcode_text.is_empty() && opcode_text.is_ascii() {
                return format!("Registry/{}", normalize_task_tail(opcode_text, opcode));
            }
            format!("Registry/Event{event_id}")
        }
    }
}

fn is_rundown_process_event(
    event_id: u16,
    event_name: Option<&str>,
    task_name: Option<&str>,
    opcode_name: Option<&str>,
) -> bool {
    if event_id == 15 {
        return true;
    }
    let joined = [event_name, task_name, opcode_name]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("/")
        .to_ascii_lowercase();
    joined.contains("rundown") || joined.contains("dcstart") || joined.contains("dcend")
}

fn take_prop(props: &mut Vec<(String, String)>, names: &[&str]) -> Option<String> {
    let index = props.iter().position(|(name, _)| {
        names
            .iter()
            .any(|candidate| name.eq_ignore_ascii_case(candidate))
    })?;
    let (_, value) = props.remove(index);
    let value = value.trim();
    (!value.is_empty() && value != "-" && value != "<parse error>").then(|| value.to_owned())
}

fn take_path_like_prop(props: &mut Vec<(String, String)>) -> Option<String> {
    let index = props
        .iter()
        .position(|(_, value)| value.contains('\\') || value.contains('/'))?;
    let (_, value) = props.remove(index);
    let value = value.trim();
    (!value.is_empty() && value != "-").then(|| value.to_owned())
}

fn remaining_details(props: &[(String, String)]) -> String {
    let mut parts = Vec::new();
    for (name, value) in props {
        let value = value.trim();
        if value.is_empty() || value == "-" || value == "<parse error>" {
            continue;
        }
        parts.push(format!("{name}={value}"));
        if parts.len() >= 24 {
            break;
        }
    }
    let mut text = parts.join("; ");
    if text.chars().count() > 512 {
        text = text.chars().take(512).collect::<String>();
        text.push_str("...");
    }
    text
}

fn format_network_target(
    source_addr: Option<&str>,
    source_port: Option<&str>,
    dest_addr: Option<&str>,
    dest_port: Option<&str>,
) -> String {
    fn endpoint(addr: Option<&str>, port: Option<&str>) -> Option<String> {
        let addr = addr?.trim();
        if addr.is_empty() {
            return None;
        }
        match port.map(str::trim).filter(|port| !port.is_empty()) {
            Some(port) if addr.contains(':') => Some(format!("[{addr}]:{port}")),
            Some(port) => Some(format!("{addr}:{port}")),
            None => Some(addr.to_owned()),
        }
    }
    match (
        endpoint(source_addr, source_port),
        endpoint(dest_addr, dest_port),
    ) {
        (Some(source), Some(dest)) => format!("{source} -> {dest}"),
        (None, Some(dest)) => dest,
        (Some(source), None) => source,
        (None, None) => String::new(),
    }
}

pub(crate) fn current_time_text() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let ticks =
        crate::domain::time::unix_secs_nanos_to_filetime_ticks(now.as_secs(), now.subsec_nanos());
    format_event_time(ticks)
}

/// 回调监控/系统拦截的驱动旧行只有 6 列时补上时间列；已有时间列时保持不变。
pub(crate) fn ensure_monitor_timestamps(
    table_key: &str,
    column_count: usize,
    rows: &mut [Vec<String>],
    timestamp: &str,
) {
    if !matches!(table_key, "monCallback" | "monIntercept") || column_count == 0 {
        return;
    }
    for row in rows {
        if row.len() + 1 == column_count {
            row.insert(0, timestamp.to_owned());
        } else if row.len() == column_count && row.first().is_none_or(|cell| cell.trim().is_empty())
        {
            row[0] = timestamp.to_owned();
        }
    }
}

fn format_event_times(ticks: u64) -> (String, String) {
    let file_time = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    unsafe {
        let mut local = FILETIME::default();
        if FileTimeToLocalFileTime(&file_time, &mut local) == 0 {
            return ("-".to_string(), "-".to_string());
        }
        let mut time = SYSTEMTIME::default();
        if FileTimeToSystemTime(&local, &mut time) == 0 {
            return ("-".to_string(), "-".to_string());
        }
        (
            format!(
                "{:02}:{:02}:{:02}.{:03}",
                time.wHour, time.wMinute, time.wSecond, time.wMilliseconds
            ),
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03}",
                time.wYear,
                time.wMonth,
                time.wDay,
                time.wHour,
                time.wMinute,
                time.wSecond,
                time.wMilliseconds
            ),
        )
    }
}

fn format_event_time(ticks: u64) -> String {
    format_event_times(ticks).0
}

#[derive(Clone, Copy)]
enum RuleField {
    Category,
    Process,
    Pid,
    Event,
    Target,
    Detail,
    Path,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleCondition {
    Contains,
    NotContains,
    Equals,
    NotEquals,
    StartsWith,
    EndsWith,
    Wildcard,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RuleAction {
    Include,
    Exclude,
}

struct CompiledRule {
    field: RuleField,
    condition: RuleCondition,
    value: String,
    value_lower: String,
    action: RuleAction,
    or_logic: bool,
}

#[derive(Default)]
struct LowerCache {
    category: Option<String>,
    process: Option<String>,
    pid: Option<String>,
    event: Option<String>,
    target: Option<String>,
    detail: Option<String>,
}

impl LowerCache {
    fn text<'a>(&'a mut self, field: RuleField, event: &EtwMonitorEvent) -> &'a str {
        let slot = match field {
            RuleField::Category => &mut self.category,
            RuleField::Process => &mut self.process,
            RuleField::Pid => &mut self.pid,
            RuleField::Event => &mut self.event,
            RuleField::Target | RuleField::Path => &mut self.target,
            RuleField::Detail => &mut self.detail,
        };
        slot.get_or_insert_with(|| match field {
            RuleField::Category => category_label(event.category).to_lowercase(),
            RuleField::Process => event.process.to_lowercase(),
            RuleField::Pid => event.pid.to_string(),
            RuleField::Event => event.event.to_lowercase(),
            RuleField::Target | RuleField::Path => event.target.to_lowercase(),
            RuleField::Detail => event.details.to_lowercase(),
        })
    }
}

impl CompiledRule {
    fn is_cheap_field(&self) -> bool {
        !matches!(self.field, RuleField::Detail)
    }

    fn matches_lower(&self, text: &str) -> bool {
        match self.condition {
            RuleCondition::Contains => text.contains(&self.value_lower),
            RuleCondition::NotContains => !text.contains(&self.value_lower),
            RuleCondition::Equals => text == self.value_lower,
            RuleCondition::NotEquals => text != self.value_lower,
            RuleCondition::StartsWith => text.starts_with(&self.value_lower),
            RuleCondition::EndsWith => text.ends_with(&self.value_lower),
            RuleCondition::Wildcard => simplematch::dowild_with(
                self.value.as_bytes(),
                text.as_bytes(),
                simplematch::Options::default().case_insensitive(true),
            ),
        }
    }

    fn matches(&self, event: &EtwMonitorEvent, cache: &mut LowerCache) -> bool {
        let text = cache.text(self.field, event);
        self.matches_lower(text)
    }
}

struct CompiledRules {
    rules: Vec<CompiledRule>,
}

impl CompiledRules {
    fn compile(input: &[EtwFilterRule]) -> Self {
        let rules = input
            .iter()
            .filter_map(|rule| {
                let value = rule.value.trim();
                if value.is_empty() {
                    return None;
                }
                Some(CompiledRule {
                    field: parse_field(&rule.field),
                    condition: parse_condition(&rule.condition),
                    value: value.to_owned(),
                    value_lower: value.to_lowercase(),
                    action: parse_action(&rule.action),
                    or_logic: parse_or_logic(&rule.logic),
                })
            })
            .collect();
        Self { rules }
    }

    fn definitely_excludes_cheap(
        &self,
        category: EtwCategory,
        label: &str,
        pid: u32,
        process: &str,
        target: &str,
    ) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let mut category_lower: Option<String> = None;
        let mut process_lower: Option<String> = None;
        let mut pid_text: Option<String> = None;
        let mut event_lower: Option<String> = None;
        let mut target_lower: Option<String> = None;
        for rule in &self.rules {
            if rule.action != RuleAction::Exclude || !rule.is_cheap_field() {
                continue;
            }
            let text = match rule.field {
                RuleField::Category => {
                    category_lower.get_or_insert_with(|| category_label(category).to_lowercase())
                }
                RuleField::Process => process_lower.get_or_insert_with(|| process.to_lowercase()),
                RuleField::Pid => pid_text.get_or_insert_with(|| pid.to_string()),
                RuleField::Event => event_lower.get_or_insert_with(|| label.to_lowercase()),
                RuleField::Target | RuleField::Path => {
                    target_lower.get_or_insert_with(|| target.to_lowercase())
                }
                RuleField::Detail => continue,
            };
            if rule.matches_lower(text) {
                return true;
            }
        }
        false
    }

    fn allows(&self, event: &EtwMonitorEvent) -> bool {
        if self.rules.is_empty() {
            return true;
        }
        let mut cache = LowerCache::default();
        let mut include_acc: Option<bool> = None;
        for rule in &self.rules {
            let matched = rule.matches(event, &mut cache);
            match rule.action {
                RuleAction::Exclude => {
                    if matched {
                        return false;
                    }
                }
                RuleAction::Include => {
                    include_acc = Some(match include_acc {
                        None => matched,
                        Some(acc) => {
                            if rule.or_logic {
                                acc || matched
                            } else {
                                acc && matched
                            }
                        }
                    });
                }
            }
        }
        include_acc.unwrap_or(true)
    }
}

fn parse_field(text: &str) -> RuleField {
    let lower = text.trim().to_lowercase();
    if lower.contains("类别") || lower.contains("category") {
        RuleField::Category
    } else if lower == "pid" || lower.contains("进程 id") || lower.contains("进程id") {
        RuleField::Pid
    } else if lower.contains("进程") || lower.contains("process") {
        RuleField::Process
    } else if lower.contains("事件") || lower.contains("event") {
        RuleField::Event
    } else if lower.contains("目标") || lower.contains("target") {
        RuleField::Target
    } else if lower.contains("详细") || lower.contains("detail") {
        RuleField::Detail
    } else if lower.contains("路径") || lower.contains("path") {
        RuleField::Path
    } else {
        RuleField::Process
    }
}

fn parse_condition(text: &str) -> RuleCondition {
    let lower = text.trim().to_lowercase();
    if lower.contains("不包含")
        || lower.contains("not contain")
        || lower.contains("does not contain")
    {
        RuleCondition::NotContains
    } else if lower.contains("不等于")
        || lower.contains("not equal")
        || lower.contains("does not equal")
    {
        RuleCondition::NotEquals
    } else if lower.contains("开头")
        || lower.contains("starts with")
        || lower.contains("start with")
    {
        RuleCondition::StartsWith
    } else if lower.contains("结尾") || lower.contains("ends with") || lower.contains("end with")
    {
        RuleCondition::EndsWith
    } else if lower.contains("通配") || lower.contains("wildcard") || lower.contains("wild card")
    {
        RuleCondition::Wildcard
    } else if lower.contains("等于") || lower.contains("equal") {
        RuleCondition::Equals
    } else {
        RuleCondition::Contains
    }
}

fn parse_action(text: &str) -> RuleAction {
    let lower = text.trim().to_lowercase();
    if lower.contains("排除") || lower.contains("exclude") {
        RuleAction::Exclude
    } else {
        RuleAction::Include
    }
}

fn parse_or_logic(text: &str) -> bool {
    let lower = text.trim().to_lowercase();
    lower.contains('或') || lower == "or" || lower.contains("||")
}

/// 回调监控事件名（参考程序回调监控过滤规则的事件列表）。
const CALLBACK_EVENT_SEEDS: &[&str] = &[
    "Process Create",
    "Process Exit",
    "Thread Create",
    "Thread Exit",
    "Load Image",
    "Process Handle",
    "RegCreateKey",
    "RegOpenKey",
    "RegSetValue",
    "RegDeleteValue",
    "RegQueryValue",
    "RegDeleteKey",
    "RegQueryKey",
    "RegEnumKey",
    "RegEnumValue",
    "RegSetInfoKey",
    "RegRenameKey",
    "RegCloseKey",
    "RegFlushKey",
    "Registry Operation",
    "CreateFile",
    "ReadFile",
    "WriteFile",
    "SetInformationFile",
    "File Operation",
    "Connect IPv4",
    "Connect IPv6",
    "Accept IPv4",
    "Accept IPv6",
    "Send IPv4",
    "Send IPv6",
    "Receive IPv4",
    "Receive IPv6",
    "Network Operation",
    "File Create",
    "File Delete",
    "File Rename",
    "Network Connect",
    "Network Send",
    "Network Receive",
    "Thread Terminate",
    "Blocked",
    "NMI Delivered",
    "Session Created",
    "Session Terminated",
    "Session Connected",
    "Session Disconnected",
    "Session Logon",
    "Session Logoff",
    "Shutdown",
    "Last Chance Shutdown",
    "Bug Check",
    "Power Setting Changed",
];

fn merge_event_options(seeds: &[&str], observed: &[String]) -> Vec<String> {
    let mut options: Vec<String> = seeds.iter().map(|name| (*name).to_owned()).collect();
    let mut extra: Vec<String> = observed
        .iter()
        .filter(|name| !name.is_empty() && !options.iter().any(|existing| existing == *name))
        .cloned()
        .collect();
    extra.sort_by_key(|name| name.to_ascii_lowercase());
    extra.dedup();
    options.extend(extra);
    options
}

fn guid_to_sys(guid: Guid) -> windows_sys::core::GUID {
    let value = guid.to_u128();
    windows_sys::core::GUID {
        data1: (value >> 96) as u32,
        data2: (value >> 80) as u16,
        data3: (value >> 64) as u16,
        data4: (value as u64).to_be_bytes(),
    }
}

fn tdh_wide_at(buffer: &[u8], offset: u32) -> String {
    if offset == 0 {
        return String::new();
    }
    let mut units = Vec::new();
    let mut pos = offset as usize;
    while pos + 2 <= buffer.len() {
        let unit = u16::from_le_bytes([buffer[pos], buffer[pos + 1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
        pos += 2;
    }
    String::from_utf16_lossy(&units)
}

fn enumerate_manifest_events(category: EtwCategory) -> Vec<String> {
    use windows_sys::Win32::System::Diagnostics::Etw::{
        EVENT_DESCRIPTOR, PROVIDER_EVENT_INFO, TRACE_EVENT_INFO,
        TdhEnumerateManifestProviderEvents, TdhGetManifestEventInformation,
    };
    let guid = guid_to_sys(category.provider_guid());
    let mut size = 0u32;
    let status =
        unsafe { TdhEnumerateManifestProviderEvents(&guid, std::ptr::null_mut(), &mut size) };
    if size == 0 || (status != 0 && status != 122) {
        return Vec::new();
    }
    let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
    let status = unsafe {
        TdhEnumerateManifestProviderEvents(
            &guid,
            buffer.as_mut_ptr().cast::<PROVIDER_EVENT_INFO>(),
            &mut size,
        )
    };
    if status != 0 {
        return Vec::new();
    }
    let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size as usize) };
    if bytes.len() < 8 {
        return Vec::new();
    }
    let count = u32::from_le_bytes(bytes[0..4].try_into().unwrap_or_default()) as usize;
    let descriptor_size = std::mem::size_of::<EVENT_DESCRIPTOR>();
    let mut names = Vec::new();
    for index in 0..count {
        let offset = 8 + index * descriptor_size;
        if offset + descriptor_size > bytes.len() {
            break;
        }
        let descriptor = unsafe {
            std::ptr::read_unaligned(bytes.as_ptr().add(offset).cast::<EVENT_DESCRIPTOR>())
        };
        if !is_supported_event(category, descriptor.Id) {
            continue;
        }
        let mut info_size = 0u32;
        let _ = unsafe {
            TdhGetManifestEventInformation(&guid, &descriptor, std::ptr::null_mut(), &mut info_size)
        };
        if info_size == 0 {
            continue;
        }
        let mut info_buf = vec![0u64; (info_size as usize).div_ceil(8)];
        let status = unsafe {
            TdhGetManifestEventInformation(
                &guid,
                &descriptor,
                info_buf.as_mut_ptr().cast::<TRACE_EVENT_INFO>(),
                &mut info_size,
            )
        };
        if status != 0 {
            continue;
        }
        let info_bytes = unsafe {
            std::slice::from_raw_parts(info_buf.as_ptr().cast::<u8>(), info_size as usize)
        };
        let info = unsafe { &*info_buf.as_ptr().cast::<TRACE_EVENT_INFO>() };
        let task_name = tdh_wide_at(info_bytes, info.TaskNameOffset);
        let opcode_name = tdh_wide_at(info_bytes, info.OpcodeNameOffset);
        let name = friendly_event_name(
            category,
            (!task_name.trim().is_empty()).then_some(task_name.as_str()),
            (!opcode_name.trim().is_empty()).then_some(opcode_name.as_str()),
            descriptor.Opcode,
            descriptor.Id,
        );
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

static ETW_EVENT_CATALOG: OnceLock<Vec<String>> = OnceLock::new();

/// 枚举四个内核 provider manifest 的所有可用事件，并转换为参考风格的英文事件名。
pub fn etw_event_name_options() -> Vec<String> {
    ETW_EVENT_CATALOG
        .get_or_init(|| {
            let mut names = Vec::new();
            for category in EtwCategory::ALL {
                for name in enumerate_manifest_events(category) {
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
            }
            if names.is_empty() {
                names = FALLBACK_ETW_EVENTS
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect();
            }
            names.sort_by_key(|name| name.to_ascii_lowercase());
            names
        })
        .clone()
}

const FALLBACK_ETW_EVENTS: &[&str] = &[
    "Process/Start",
    "Process/Stop",
    "Thread/Start",
    "Thread/Stop",
    "Image/Load",
    "Image/Unload",
    "FileIo/NameCreate",
    "FileIo/NameDelete",
    "FileIo/Create",
    "FileIo/Cleanup",
    "FileIo/Close",
    "FileIo/Read",
    "FileIo/Write",
    "FileIo/SetInfo",
    "FileIo/SetDelete",
    "FileIo/Rename",
    "FileIo/DirEnum",
    "FileIo/Flush",
    "FileIo/QueryInfo",
    "FileIo/Fsctl",
    "FileIo/OperationEnd",
    "FileIo/DirNotify",
    "FileIo/DeletePath",
    "FileIo/RenamePath",
    "FileIo/SetLinkPath",
    "FileIo/CreateNewFile",
    "FileIo/SetSecurity",
    "FileIo/QuerySecurity",
    "FileIo/SetEA",
    "FileIo/QueryEA",
    "Registry/CreateKey",
    "Registry/OpenKey",
    "Registry/DeleteKey",
    "Registry/QueryKey",
    "Registry/SetValueKey",
    "Registry/DeleteValueKey",
    "Registry/QueryValueKey",
    "Registry/EnumerateKey",
    "Registry/EnumerateValueKey",
    "Registry/QueryMultipleValueKey",
    "Registry/SetInformationKey",
    "Registry/FlushKey",
    "Registry/CloseKey",
    "Registry/QuerySecurityKey",
    "Registry/SetSecurityKey",
    "Network/TcpSend",
    "Network/TcpReceive",
    "Network/TcpConnect",
    "Network/TcpDisconnect",
    "Network/TcpRetransmit",
    "Network/TcpAccept",
    "Network/TcpReconnect",
    "Network/TcpConnectFailed",
    "Network/TcpCopyData",
    "Network/UdpSend",
    "Network/UdpReceive",
    "Network/UdpConnectFailed",
];

pub fn callback_event_name_options(observed: &[String]) -> Vec<String> {
    merge_event_options(CALLBACK_EVENT_SEEDS, observed)
}

#[cfg(test)]
mod tests {
    use super::ensure_monitor_timestamps;

    #[test]
    fn adds_timestamp_to_legacy_callback_and_intercept_rows() {
        for key in ["monCallback", "monIntercept"] {
            let mut rows = vec![vec![
                "svchost.exe".to_owned(),
                "4580".to_owned(),
                "Open".to_owned(),
                r"C:\Windows".to_owned(),
                "Success".to_owned(),
                "detail".to_owned(),
            ]];
            ensure_monitor_timestamps(key, 7, &mut rows, "14:25:20.389");
            assert_eq!(rows[0].len(), 7);
            assert_eq!(rows[0][0], "14:25:20.389");
            assert_eq!(rows[0][1], "svchost.exe");
        }
    }

    #[test]
    fn leaves_existing_monitor_timestamp_untouched() {
        let mut rows = vec![vec![
            "14:00:00.000".to_owned(),
            "svchost.exe".to_owned(),
            "4580".to_owned(),
            "Open".to_owned(),
            r"C:\Windows".to_owned(),
            "Success".to_owned(),
            "detail".to_owned(),
        ]];
        ensure_monitor_timestamps("monCallback", 7, &mut rows, "14:25:20.389");
        assert_eq!(rows[0][0], "14:00:00.000");
    }
}

#[cfg(test)]
mod filter_cache_tests {
    use super::*;

    fn sample_event() -> EtwMonitorEvent {
        EtwMonitorEvent {
            time: String::new(),
            full_time: String::new(),
            category: EtwCategory::File,
            event: "FileIo/Write".into(),
            pid: 42,
            thread_id: 0,
            ppid: 0,
            process: "notepad.exe".into(),
            process_path: String::new(),
            command_line: String::new(),
            target: r"C:\Temp\a.txt".into(),
            details: String::new(),
            properties: Vec::new(),
            provider: String::new(),
            provider_guid: String::new(),
            event_id: 1,
            opcode: 0,
            version: 0,
            stack: Vec::new(),
        }
    }

    #[test]
    fn rules_lowercase_fields_once_and_prefilter_cheap_excludes() {
        let rules = CompiledRules::compile(&[EtwFilterRule {
            field: "事件".into(),
            condition: "包含".into(),
            value: "fileio/write".into(),
            action: "排除".into(),
            logic: "逻辑与".into(),
        }]);
        assert!(rules.definitely_excludes_cheap(
            EtwCategory::File,
            "FileIo/Write",
            42,
            "notepad.exe",
            r"C:\Temp\a.txt"
        ));
        assert!(!rules.allows(&sample_event()));
        // 同一事件大小写不同也应命中，且不依赖规则字段重复小写化。
        let rules = CompiledRules::compile(&[EtwFilterRule {
            field: "进程".into(),
            condition: "包含".into(),
            value: "NOTEPAD.EXE".into(),
            action: "包含".into(),
            logic: "逻辑与".into(),
        }]);
        assert!(rules.allows(&sample_event()));
    }

    #[test]
    fn event_labels_use_reference_style_names() {
        let label = |category, event_id| friendly_event_name(category, None, None, 0, event_id);
        assert_eq!(label(EtwCategory::Process, 1), "Process/Start");
        assert_eq!(label(EtwCategory::Process, 2), "Process/Stop");
        assert_eq!(label(EtwCategory::Process, 3), "Thread/Start");
        assert_eq!(label(EtwCategory::Process, 4), "Thread/Stop");
        assert_eq!(label(EtwCategory::Process, 5), "Image/Load");
        assert_eq!(label(EtwCategory::File, 12), "FileIo/Create");
        assert_eq!(label(EtwCategory::File, 15), "FileIo/Read");
        assert_eq!(label(EtwCategory::File, 16), "FileIo/Write");
        assert_eq!(label(EtwCategory::File, 22), "FileIo/QueryInfo");
        assert_eq!(label(EtwCategory::Registry, 1), "Registry/CreateKey");
        assert_eq!(label(EtwCategory::Registry, 2), "Registry/OpenKey");
        assert_eq!(label(EtwCategory::Registry, 5), "Registry/SetValueKey");
        assert_eq!(label(EtwCategory::Network, 10), "Network/TcpSend");
        assert_eq!(label(EtwCategory::Network, 42), "Network/UdpSend");
        assert_eq!(label(EtwCategory::Network, 49), "Network/UdpConnectFailed");
        assert_eq!(
            friendly_event_name(
                EtwCategory::Network,
                Some("KERNEL_NETWORK_TASK_TCPIP"),
                Some("Data sent. "),
                0,
                10
            ),
            "Network/TcpSend"
        );
        assert_eq!(
            friendly_event_name(
                EtwCategory::Network,
                Some("KERNEL_NETWORK_TASK_UDPIP"),
                Some("Data received over UDP protocol. "),
                0,
                43
            ),
            "Network/UdpReceive"
        );
    }

    #[test]
    fn manifest_catalog_contains_only_supported_events() {
        let names = etw_event_name_options();
        assert!(names.iter().any(|name| name == "FileIo/QueryInfo"));
        assert!(names.iter().any(|name| name == "Process/Start"));
        assert!(names.iter().any(|name| name == "Registry/CreateKey"));
        assert!(names.iter().any(|name| name.starts_with("Network/")));
        assert!(names.iter().all(|name| name.is_ascii()));
        assert!(names.len() >= 50);
        assert!(names.iter().all(|name| !name.contains("RegistryPerf")));
        assert!(names.iter().all(|name| !name.contains("Silo")));
        assert!(names.iter().all(|name| !name.contains("Freeze")));
    }

    #[test]
    fn unsupported_event_ids_are_not_monitored() {
        assert!(is_supported_event(EtwCategory::Process, 1));
        assert!(!is_supported_event(EtwCategory::Process, 7));
        assert!(!is_supported_event(EtwCategory::Process, 15));
        assert!(is_supported_event(EtwCategory::File, 12));
        assert!(!is_supported_event(EtwCategory::File, 9));
        assert!(is_supported_event(EtwCategory::Registry, 1));
        assert!(!is_supported_event(EtwCategory::Registry, 16));
        assert!(is_supported_event(EtwCategory::Network, 10));
        assert!(!is_supported_event(EtwCategory::Network, 19));
    }

    #[test]
    fn detail_properties_use_reference_aliases_and_separator() {
        let props = vec![
            ("Irp".to_owned(), "0x1".to_owned()),
            ("ExtraInformation".to_owned(), "0x0".to_owned()),
            ("IssuingThreadId".to_owned(), "10516".to_owned()),
            ("FileKey".to_owned(), "0xffff".to_owned()),
            ("FileObject".to_owned(), "0xffff".to_owned()),
            ("InfoClass".to_owned(), "9".to_owned()),
        ];
        let mut display: Vec<(String, String)> = props
            .into_iter()
            .map(|(name, value)| (friendly_property_name(&name), value))
            .collect();
        display.sort_by(|left, right| {
            left.0
                .to_ascii_lowercase()
                .cmp(&right.0.to_ascii_lowercase())
                .then_with(|| left.0.cmp(&right.0))
        });
        assert_eq!(
            remaining_details(&display),
            "ExtraInfo=0x0; FileKey=0xffff; FileObject=0xffff; InfoClass=9; IrpPtr=0x1; TTID=10516"
        );
    }

    #[test]
    fn device_paths_normalize_to_dos_paths() {
        let mut cache = ProcessCache::new();
        cache.device_map = std::sync::Arc::new(vec![(
            r"\Device\HarddiskVolume3".to_owned(),
            "C:".to_owned(),
        )]);
        assert_eq!(
            cache.normalize_event_path(r"\Device\HarddiskVolume3\Users\Example\pwsh.exe"),
            r"C:\Users\Example\pwsh.exe"
        );
        assert_eq!(
            cache.normalize_event_path(r"\??\C:\Windows\System32\cmd.exe"),
            r"C:\Windows\System32\cmd.exe"
        );
    }

    #[test]
    fn process_cache_reset_clears_previous_pid_metadata_and_bounds_entries() {
        let mut cache = ProcessCache::new();
        cache.clock = 5;
        cache.reset_process(
            123456,
            "old.exe".into(),
            r"C:\old.exe".into(),
            10,
            "old.exe --old".into(),
        );
        let old = cache.resolve_meta(123456);
        assert_eq!(old.process_name_for_test(), "old.exe");
        cache.reset_process(
            123456,
            "new.exe".into(),
            r"C:\new.exe".into(),
            20,
            "new.exe --new".into(),
        );
        let new = cache.resolve_meta(123456);
        assert_eq!(new.name, "new.exe");
        assert_eq!(new.path, r"C:\new.exe");
        assert_eq!(new.command_line, "new.exe --new");
        for index in 0..(MAX_PROCESS_CACHE_ENTRIES + 20) {
            cache.reset_process(
                900_000 + index as u32,
                "x.exe".into(),
                "C:\\x.exe".into(),
                1,
                "x".into(),
            );
        }
        cache.evict_overflow();
        assert!(cache.entries.len() <= MAX_PROCESS_CACHE_ENTRIES);
    }
}

impl ProcessCacheEntry {
    #[cfg(test)]
    fn process_name_for_test(&self) -> &str {
        &self.name
    }
}
