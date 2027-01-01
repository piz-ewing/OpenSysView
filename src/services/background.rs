//! 统一的异步后台数据加载基础设施。
//!
//! - [`OneShot`]：窗口内一次性读取任务（内存读取、文件读取、导出等）。
//! - [`TaskCenter`]：按 key 去重/替换的应用级数据任务中心，结果在 UI 线程统一合入状态。

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;

use crate::domain::process_details::{
    DetailTable, HandleInfo, MemScanInfo, MemoryInfo, NetworkInfo, ProcessDetails,
};

pub type Wake = Arc<dyn Fn() + Send + Sync>;

/// 轻量取消令牌；提交 replace 任务时会先取消旧任务。
#[derive(Clone, Debug, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

struct PoolJob {
    run: Box<dyn FnOnce() + Send + 'static>,
    cancel: Option<CancelToken>,
}

impl PoolJob {
    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
    }
}

/// 队列上限；超出时优先丢弃已取消任务，仍满则拒绝新任务，避免内存峰值无界增长。
const MAX_QUEUED_JOBS: usize = 256;

struct WorkerPool {
    queue: Mutex<VecDeque<PoolJob>>,
    ready: Condvar,
}

fn log_panic_payload(context: &str, payload: Box<dyn std::any::Any + Send>) {
    let message = if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "non-string panic payload".to_owned()
    };
    log::error!("后台任务 panic（{context}）: {message}");
}

fn worker_pool() -> &'static Arc<WorkerPool> {
    static POOL: OnceLock<Arc<WorkerPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let pool = Arc::new(WorkerPool {
            queue: Mutex::new(VecDeque::new()),
            ready: Condvar::new(),
        });
        let workers = thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(4)
            .clamp(4, 8);
        for index in 0..workers {
            let pool = Arc::clone(&pool);
            let spawn = thread::Builder::new()
                .name(format!("opensysview-worker-{index}"))
                .spawn(move || {
                    loop {
                        let job = {
                            let mut queue = pool.queue.lock().unwrap_or_else(|e| e.into_inner());
                            loop {
                                if let Some(job) = queue.pop_front() {
                                    if job.cancelled() {
                                        continue;
                                    }
                                    break job;
                                }
                                queue = pool.ready.wait(queue).unwrap_or_else(|e| e.into_inner());
                            }
                        };
                        if !job.cancelled() {
                            (job.run)();
                        }
                    }
                });
            if let Err(error) = spawn {
                log::error!("无法创建后台工作线程 opensysview-worker-{index}: {error}");
            }
        }
        pool
    })
}

fn enqueue_job(job: impl FnOnce() + Send + 'static, cancel: Option<CancelToken>) -> bool {
    let pool = worker_pool();
    let mut queue = pool.queue.lock().unwrap_or_else(|e| e.into_inner());
    // 接近容量时才清理已取消的排队任务，避免每次提交都全量 retain。
    if queue.len() >= MAX_QUEUED_JOBS / 2 {
        queue.retain(|queued| !queued.cancelled());
    }
    if queue.len() >= MAX_QUEUED_JOBS {
        log::warn!("后台任务队列已满（{MAX_QUEUED_JOBS}），拒绝新任务");
        return false;
    }
    queue.push_back(PoolJob {
        run: Box::new(job),
        cancel,
    });
    pool.ready.notify_one();
    true
}

/// 嵌套并行任务（内存/模块/句柄搜索）的全局并发预算。
struct WorkBudget {
    active: Mutex<usize>,
    ready: Condvar,
    limit: usize,
}

fn work_budget() -> &'static WorkBudget {
    static BUDGET: OnceLock<WorkBudget> = OnceLock::new();
    BUDGET.get_or_init(|| WorkBudget {
        active: Mutex::new(0),
        ready: Condvar::new(),
        limit: thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(4)
            .clamp(4, 8),
    })
}

pub struct WorkPermit {
    budget: &'static WorkBudget,
}

impl Drop for WorkPermit {
    fn drop(&mut self) {
        let mut active = self
            .budget
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        *active = active.saturating_sub(1);
        self.budget.ready.notify_one();
    }
}

/// 获取一个嵌套并行工作名额；调用线程会被阻塞直到有预算。
pub fn acquire_work_permit() -> WorkPermit {
    let budget = work_budget();
    let mut active = budget
        .active
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    while *active >= budget.limit {
        active = budget
            .ready
            .wait(active)
            .unwrap_or_else(|error| error.into_inner());
    }
    *active += 1;
    WorkPermit { budget }
}

/// 限制单个嵌套并行操作的 worker 数，避免每次请求都按 32 扩张线程。
pub fn parallel_worker_limit(requested: usize, max_jobs: usize) -> usize {
    let cap = thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(4)
        .clamp(2, 4);
    requested.clamp(1, cap).min(max_jobs.max(1))
}

/// 一次性后台任务的一次轮询结果。
pub enum OneShotPoll<T> {
    Pending,
    Ready(T),
    Failed,
}

/// 后台执行一个任务，结果通过通道交给 UI 线程轮询；丢弃时通知任务取消。
pub struct OneShot<T> {
    receiver: Receiver<T>,
    cancel: CancelToken,
}

impl<T: Send + 'static> OneShot<T> {
    pub fn spawn(task: impl FnOnce() -> T + Send + 'static) -> Self {
        Self::spawn_cancellable(move |_| task())
    }

    pub fn spawn_cancellable(task: impl FnOnce(CancelToken) -> T + Send + 'static) -> Self {
        let (sender, receiver) = mpsc::channel();
        let cancel = CancelToken::new();
        let task_cancel = cancel.clone();
        let queued_cancel = cancel.clone();
        if !enqueue_job(
            move || {
                if task_cancel.is_cancelled() {
                    return;
                }
                match catch_unwind(AssertUnwindSafe(move || task(task_cancel))) {
                    Ok(value) => {
                        let _ = sender.send(value);
                    }
                    Err(payload) => log_panic_payload("oneshot", payload),
                }
            },
            Some(queued_cancel),
        ) {
            // 闭包被丢弃时 sender 也会断开，poll 返回 Failed。
        }
        Self { receiver, cancel }
    }

    pub fn spawn_cancellable_with_wake(
        task: impl FnOnce(CancelToken) -> T + Send + 'static,
        wake: Option<Wake>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let cancel = CancelToken::new();
        let task_cancel = cancel.clone();
        let queued_cancel = cancel.clone();
        let job_wake = wake.clone();
        let queued = enqueue_job(
            move || {
                if task_cancel.is_cancelled() {
                    return;
                }
                match catch_unwind(AssertUnwindSafe(move || task(task_cancel))) {
                    Ok(value) => {
                        let _ = sender.send(value);
                    }
                    Err(payload) => log_panic_payload("oneshot", payload),
                }
                if let Some(wake) = job_wake {
                    wake();
                }
            },
            Some(queued_cancel),
        );
        if !queued {
            if let Some(wake) = wake {
                wake();
            }
        }
        Self { receiver, cancel }
    }

    /// 任务完成后通过 `wake` 唤醒 UI，无需在渲染循环中轮询 repaint。
    pub fn spawn_with_wake(task: impl FnOnce() -> T + Send + 'static, wake: Wake) -> Self {
        let (sender, receiver) = mpsc::channel();
        let cancel = CancelToken::new();
        let task_cancel = cancel.clone();
        let queued_cancel = cancel.clone();
        let job_wake = wake.clone();
        let queued = enqueue_job(
            move || {
                if task_cancel.is_cancelled() {
                    return;
                }
                match catch_unwind(AssertUnwindSafe(task)) {
                    Ok(value) => {
                        let _ = sender.send(value);
                    }
                    Err(payload) => log_panic_payload("oneshot", payload),
                }
                job_wake();
            },
            Some(queued_cancel),
        );
        if !queued {
            wake();
        }
        Self { receiver, cancel }
    }

    pub fn spawn_wake_optional(
        task: impl FnOnce() -> T + Send + 'static,
        wake: Option<Wake>,
    ) -> Self {
        match wake {
            Some(wake) => Self::spawn_with_wake(task, wake),
            None => Self::spawn(task),
        }
    }

    /// 在独立 OS 线程里执行一次性任务；用于可能长时间阻塞（如等待目标 DllMain）的调用，
    /// 避免占用共享工作线程池。线程若阻塞不影响 UI 与其他后台任务。
    pub fn spawn_dedicated_with_wake(
        thread_name: &str,
        task: impl FnOnce() -> T + Send + 'static,
        wake: Option<Wake>,
    ) -> Self {
        Self::spawn_dedicated_cancellable_with_wake(thread_name, move |_| task(), wake)
    }

    pub fn spawn_dedicated_cancellable_with_wake(
        thread_name: &str,
        task: impl FnOnce(CancelToken) -> T + Send + 'static,
        wake: Option<Wake>,
    ) -> Self {
        let (sender, receiver) = mpsc::channel();
        let cancel = CancelToken::new();
        let task_cancel = cancel.clone();
        let job_wake = wake.clone();
        let builder = thread::Builder::new().name(thread_name.to_owned());
        let spawn_result = builder.spawn(move || {
            if task_cancel.is_cancelled() {
                if let Some(wake) = job_wake {
                    wake();
                }
                return;
            }
            match catch_unwind(AssertUnwindSafe(move || task(task_cancel))) {
                Ok(value) => {
                    let _ = sender.send(value);
                }
                Err(payload) => log_panic_payload("dedicated", payload),
            }
            if let Some(wake) = job_wake {
                wake();
            }
        });
        if let Err(error) = spawn_result {
            log::error!("无法创建独立后台线程 {thread_name}: {error}");
            if let Some(wake) = wake {
                wake();
            }
        }
        Self { receiver, cancel }
    }

    pub fn poll(&mut self) -> OneShotPoll<T> {
        match self.receiver.try_recv() {
            Ok(value) => OneShotPoll::Ready(value),
            Err(TryRecvError::Empty) => OneShotPoll::Pending,
            Err(TryRecvError::Disconnected) => OneShotPoll::Failed,
        }
    }
}

/// 统一 `Option<OneShot<T>>` 槽位的轮询：完成或失败时自动取出清空，Pending 时保留。
pub fn poll_slot<T: Send + 'static>(slot: &mut Option<OneShot<T>>) -> Option<OneShotPoll<T>> {
    let done = match slot.as_mut()?.poll() {
        OneShotPoll::Pending => return None,
        done => done,
    };
    slot.take();
    Some(done)
}

impl<T> Drop for OneShot<T> {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// 可加载内核符号的系统回调表。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelSymbolTable {
    NotifyCallbacks,
    NotifyTimers,
    NotifyWorkers,
    NotifySysThreads,
    WfpCallouts,
    NetDispatch(crate::windows::kernel::driver_control::KernelTable),
    Ssdt,
    ShadowSsdt,
    Ndis,
}

impl KernelSymbolTable {
    pub fn table_key(self) -> &'static str {
        match self {
            Self::NotifyCallbacks => "notifyCallbacks",
            Self::NotifyTimers => "notifyTimers",
            Self::NotifyWorkers => "notifyWorkers",
            Self::NotifySysThreads => "notifySysThreads",
            Self::WfpCallouts => "wfpCallouts",
            Self::NetDispatch(table) => table.table_key(),
            Self::Ssdt => "ssdt",
            Self::ShadowSsdt => "shadowSsdt",
            Self::Ndis => "ndis",
        }
    }

    pub fn symbol_column(self) -> usize {
        match self {
            Self::NotifyCallbacks => 7,
            Self::NotifyTimers | Self::NotifyWorkers | Self::NotifySysThreads => 9,
            Self::WfpCallouts => 8,
            Self::NetDispatch(_) => 6,
            Self::Ssdt | Self::ShadowSsdt => 2,
            Self::Ndis => 8,
        }
    }

    pub fn address_column(self) -> usize {
        match self {
            Self::NotifyCallbacks | Self::NotifyTimers => 0,
            Self::NotifyWorkers | Self::NotifySysThreads => 5,
            Self::WfpCallouts => 2,
            Self::NetDispatch(_) => 1,
            Self::Ssdt | Self::ShadowSsdt => 3,
            Self::Ndis => 1,
        }
    }

    pub fn path_column(self) -> usize {
        match self {
            Self::NotifyCallbacks => 2,
            Self::NotifyTimers => 4,
            Self::NotifyWorkers | Self::NotifySysThreads => 6,
            Self::WfpCallouts => 5,
            Self::NetDispatch(_) => 2,
            Self::Ssdt | Self::ShadowSsdt => 4,
            Self::Ndis => 4,
        }
    }

    /// 该表用于符号加载的地址列；WFP Callouts 行的 Classify/Notify/FlowDelete
    /// 任意一个都可能是指向其他驱动的函数指针。
    pub fn address_columns(self) -> &'static [usize] {
        match self {
            Self::WfpCallouts => &[2, 3, 4],
            _ => &[],
        }
    }

    pub fn primary_address(self, row: &[String]) -> Option<u64> {
        if !self.address_columns().is_empty() {
            return self.address_columns().iter().find_map(|column| {
                row.get(*column)
                    .and_then(|value| crate::domain::common::parse_hex_u64(value.trim()))
            });
        }
        row.get(self.address_column())
            .and_then(|value| crate::domain::common::parse_hex_u64(value.trim()))
    }

    pub fn row_matches_address(self, row: &[String], address: u64) -> bool {
        if !self.address_columns().is_empty() {
            return self.address_columns().iter().any(|column| {
                row.get(*column)
                    .and_then(|value| crate::domain::common::parse_hex_u64(value.trim()))
                    == Some(address)
            });
        }
        row.get(self.address_column())
            .and_then(|value| crate::domain::common::parse_hex_u64(value.trim()))
            == Some(address)
    }
}

fn group_kernel_entries(entries: Vec<(u64, String)>) -> Vec<((String, u64, u64), Vec<u64>)> {
    if entries.is_empty() {
        return Vec::new();
    }
    let modules = crate::windows::kernel::drivers::system_module_images();
    let mut groups: HashMap<(String, u64, u64), Vec<u64>> = HashMap::new();
    for (address, hint) in entries {
        let hint = hint.trim();
        let hint = if hint == "-" { "" } else { hint };
        let module = modules
            .iter()
            .find(|(_, base, size, _)| {
                *size > 0 && address >= *base && address < base.saturating_add(*size as u64)
            })
            .or_else(|| {
                (!hint.is_empty())
                    .then(|| {
                        modules
                            .iter()
                            .find(|(_, _, _, path)| path.eq_ignore_ascii_case(hint))
                    })
                    .flatten()
            });
        let Some((_, base, size, path)) = module else {
            continue;
        };
        let path = if path.trim().is_empty() {
            hint.to_owned()
        } else {
            path.clone()
        };
        if path.is_empty() || *base == 0 || *size == 0 {
            continue;
        }
        groups
            .entry((path, *base, u64::from(*size)))
            .or_default()
            .push(address);
    }
    let mut grouped: Vec<((String, u64, u64), Vec<u64>)> = groups.into_iter().collect();
    grouped.sort_by(|left, right| left.0.cmp(&right.0));
    for (_, addresses) in &mut grouped {
        addresses.sort_unstable();
        addresses.dedup();
    }
    grouped
}

/// 弱加载：仅按内核模块从本地 PDB 缓存解析一组地址的符号，不触发下载。
pub fn resolve_cached_kernel_entries(
    entries: Vec<(u64, String)>,
    cache_dir: &str,
) -> Vec<(u64, String)> {
    let mut symbols = HashMap::new();
    for ((path, base, size), addresses) in group_kernel_entries(entries) {
        match crate::windows::process::process_details::resolve_kernel_symbols_from_cache(
            &path, base, size, &addresses, cache_dir,
        ) {
            Ok(Some(results)) => {
                for (address, name) in results {
                    if let Some(name) = name {
                        symbols.insert(address, name);
                    }
                }
            }
            Ok(None) => {}
            Err(error) => log::debug!("内核符号缓存解析失败：{error}"),
        }
    }
    let mut symbols: Vec<(u64, String)> = symbols.into_iter().collect();
    symbols.sort_by_key(|(address, _)| *address);
    symbols
}

/// 强加载：按内核模块解析一组地址的符号；缓存缺失时下载 PDB 后解析。
pub fn resolve_kernel_entries(
    entries: Vec<(u64, String)>,
    cache_dir: &str,
    symbol_repo: usize,
) -> SymbolLoadResult {
    let mut symbols = HashMap::new();
    let mut errors = Vec::new();
    for ((path, base, size), addresses) in group_kernel_entries(entries) {
        match crate::windows::process::process_details::resolve_kernel_symbols_with_cache(
            &path, base, size, &addresses, cache_dir, symbol_repo,
        ) {
            Ok(results) => {
                for (address, name) in results {
                    if let Some(name) = name {
                        symbols.insert(address, name);
                    }
                }
            }
            Err(error) => {
                log::debug!("内核符号解析失败（{path}）：{error}");
                errors.push(format!("{path}: {error}"));
            }
        }
    }
    let mut symbols: Vec<(u64, String)> = symbols.into_iter().collect();
    symbols.sort_by_key(|(address, _)| *address);
    SymbolLoadResult { symbols, errors }
}

/// 后台符号解析结果：解析成功的 `(地址, 符号名)` 与按模块汇总的错误信息。
#[derive(Clone, Debug, Default)]
pub struct SymbolLoadResult {
    pub symbols: Vec<(u64, String)>,
    pub errors: Vec<String>,
}

/// 内存编辑器后台加载符号的结果。
#[derive(Clone, Debug)]
pub enum MemSymbolOutcome {
    Loaded { symbols: Vec<(u64, String)> },
    NoSymbols,
    ModuleNotFound,
    Failed(String),
}

/// 应用级数据任务结果合并后交给 UI 线程的负载。
pub enum DataJobValue {
    ProcessDetails(ProcessDetails),
    ProcessMemory(DetailTable, Vec<MemoryInfo>),
    ProcessHandles(DetailTable, Vec<HandleInfo>),
    MemScan(DetailTable, Vec<MemScanInfo>),
    ProcessNetwork(DetailTable, Vec<NetworkInfo>),
    ProcessKcbSymbols(SymbolLoadResult),
    ThreadStackSymbols(SymbolLoadResult),
    MemRwSymbols(MemSymbolOutcome),
    KernelSystemInfo(Vec<(String, String)>),
    KernelHardwareInfo(String),
    KernelDrivers(crate::windows::kernel::drivers::DriverList),
    KernelUnloadedDrivers(crate::windows::kernel::drivers::UnloadedDriverList),
    KernelTableRows(Vec<Vec<String>>),
    DriverInfoRows(Vec<Vec<String>>),
    MinifilterOpsRows(Vec<Vec<String>>),
    DriverActionDone(String),
    DriverDispatchSymbols(SymbolLoadResult),
    NotifyActionDone(String),
    WfpFilterDeleted,
    WfpBlocksCleared(usize),
    NdisProperties(Vec<(String, String)>),
    SpiRows(crate::windows::network::spi::SpiList),
    SpiActionDone(String),
    GuiHookActionDone(String),
    KernelTableSymbols(SymbolLoadResult),
    KernelSysThreads(Vec<Vec<String>>),
    MemoryLayout(Vec<crate::data::TreeNode>),
    ObjectTypes(Vec<Vec<String>>),
    ObjectSections(Vec<Vec<String>>),
    GuiWindows(Vec<Vec<String>>),
    GuiAtoms(Vec<Vec<String>>),
    MemoryStats(Vec<Vec<String>>),
    StorageUnlock(Vec<Vec<String>>),
    SectionDump(String),
    MemSearch(Vec<Vec<String>>),
    SecurityAv(Vec<Vec<String>>),
    SecurityUpdate(Vec<Vec<String>>),
    SecurityDefender(Vec<Vec<String>>),
    SecurityDefenderExcl(Vec<Vec<String>>),
    SecurityHyperV(crate::windows::security::security::HyperVData),
    DefenderActionDone,
    StartupItems(Vec<crate::data::TreeNode>),
    ScheduledTasks(crate::windows::security::tasks::TaskList),
    Services(crate::windows::security::services::ServiceList),
    Hijack(Vec<crate::data::TreeNode>),
    NetworkPorts(Vec<Vec<String>>),
    NetworkRoutes(Vec<Vec<String>>),
    FirewallRules(crate::windows::network::network::FirewallRuleList),
    LogRows(Vec<Vec<String>>),
}

/// 应用级数据任务键，按 PID + 数据类型区分。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DataJobKey {
    ProcessDetails(u32, crate::domain::process_details::ProcessDetailsScope),
    ProcessMemory(u32),
    ProcessHandles(u32),
    MemScan(u32),
    ProcessNetwork(u32),
    ProcessKcbSymbols(u32),
    ThreadStackSymbols(u32, u32),
    MemRwSymbols { pid: u32, addr: u64 },
    KernelSystemInfo,
    KernelHardwareInfo,
    KernelDrivers,
    KernelUnloadedDrivers,
    KernelTable(crate::windows::kernel::driver_control::KernelTable),
    MonitorTable(crate::windows::kernel::driver_control::KernelTable, bool),
    DriverDevices(u64),
    DriverIoDispatch(u64),
    MinifilterOps(u64),
    DriverDispatch(u64, bool),
    DriverDispatchSymbols(u64),
    NotifyAction(crate::windows::kernel::driver_control::NotifyAction),
    NetDispatch(crate::windows::kernel::driver_control::KernelTable, bool),
    WfpFilterDelete(u64),
    WfpClearBlocks,
    NdisProperties(u64),
    SpiList,
    SpiAction(crate::windows::network::spi::SpiAction),
    GuiHookAction(crate::windows::kernel::driver_control::GuiHookKind),
    KernelTableSymbols(KernelSymbolTable),
    KernelTableWeakSymbols(KernelSymbolTable),
    DriverDispatchWeakSymbols(u64),
    EtwStackSymbols(u64, u32),
    KernelSysThreads,
    MemoryLayout,
    ObjectTypes,
    ObjectSections,
    GuiWindows,
    GuiAtoms,
    MemoryStats,
    StorageUnlock,
    SectionDump,
    MemSearch,
    SecurityAv,
    SecurityUpdate,
    SecurityDefender,
    SecurityDefenderExcl,
    SecurityHyperV,
    DefenderAction(crate::windows::security::security::DefenderAction),
    StartupItems,
    ScheduledTasks,
    Services,
    Hijack,
    NetworkPorts,
    NetworkRoutes,
    FirewallRules,
    LogRows(usize),
}

pub type DataTaskCenter = TaskCenter<DataJobKey, DataJobValue>;

/// 后台任务返回给 UI 线程的统一结果：typed error + 本次调用关联 id。
pub struct TaskOutcome<V> {
    pub correlation_id: u64,
    pub result: Result<V, crate::application::error::AppError>,
}

/// 按键管理后台任务：同一 key 默认只保留一个任务，`replace` 会取消旧任务并用新任务覆盖结果。
pub struct TaskCenter<K, V> {
    sender: Sender<(K, u64, TaskOutcome<V>)>,
    receiver: Receiver<(K, u64, TaskOutcome<V>)>,
    pending: HashMap<K, (u64, CancelToken)>,
    next_generation: u64,
}

impl<K, V> Default for TaskCenter<K, V> {
    fn default() -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            sender,
            receiver,
            pending: HashMap::new(),
            next_generation: 0,
        }
    }
}

impl<K: Eq + Hash + Clone + Send + 'static, V: Send + 'static> TaskCenter<K, V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_pending(&self, key: &K) -> bool {
        self.pending.contains_key(key)
    }

    pub fn any_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub fn submit(
        &mut self,
        key: K,
        task: impl FnOnce() -> Result<V, crate::application::error::AppError> + Send + 'static,
        wake: Option<Wake>,
        replace: bool,
    ) {
        let correlation_id = crate::application::operation::next_correlation_id();
        self.submit_correlated_inner(key, correlation_id, move |_| task(), wake, replace);
    }

    /// 与 `submit` 相同，但把取消令牌传给任务函数，供长任务在循环内检查。
    pub fn submit_cancellable(
        &mut self,
        key: K,
        task: impl FnOnce(CancelToken) -> Result<V, crate::application::error::AppError>
        + Send
        + 'static,
        wake: Option<Wake>,
        replace: bool,
    ) {
        let correlation_id = crate::application::operation::next_correlation_id();
        self.submit_correlated_inner(key, correlation_id, task, wake, replace);
    }

    pub fn submit_cancellable_correlated(
        &mut self,
        key: K,
        correlation_id: u64,
        task: impl FnOnce(CancelToken) -> Result<V, crate::application::error::AppError>
        + Send
        + 'static,
        wake: Option<Wake>,
        replace: bool,
    ) {
        self.submit_correlated_inner(key, correlation_id, task, wake, replace);
    }

    fn submit_correlated_inner(
        &mut self,
        key: K,
        correlation_id: u64,
        task: impl FnOnce(CancelToken) -> Result<V, crate::application::error::AppError>
        + Send
        + 'static,
        wake: Option<Wake>,
        replace: bool,
    ) {
        if let Some((_, previous)) = self.pending.get(&key) {
            if !replace {
                return;
            }
            previous.cancel();
        }
        self.next_generation = self.next_generation.wrapping_add(1);
        let generation = self.next_generation;
        let cancel = CancelToken::new();
        self.pending
            .insert(key.clone(), (generation, cancel.clone()));
        let sender = self.sender.clone();
        let job_key = key.clone();
        let job_cancel = cancel.clone();
        let job_wake = wake.clone();
        let queued = enqueue_job(
            move || {
                if job_cancel.is_cancelled() {
                    return;
                }
                let task_cancel = job_cancel.clone();
                let result = match catch_unwind(AssertUnwindSafe(move || task(task_cancel))) {
                    Ok(result) => result,
                    Err(payload) => {
                        log_panic_payload("task-center", payload);
                        Err(crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Panicked,
                        ))
                    }
                };
                let _ = sender.send((
                    job_key,
                    generation,
                    TaskOutcome {
                        correlation_id,
                        result,
                    },
                ));
                if let Some(wake) = job_wake {
                    wake();
                }
            },
            Some(cancel),
        );
        if !queued {
            let _ = self.sender.send((
                key,
                generation,
                TaskOutcome {
                    correlation_id,
                    result: Err(crate::application::error::AppError::Background(
                        crate::application::error::BackgroundError::QueueFull,
                    )),
                },
            ));
            if let Some(wake) = wake {
                wake();
            }
        }
    }

    pub fn poll(&mut self) -> Vec<(K, u64, Result<V, crate::application::error::AppError>)> {
        let mut finished = Vec::new();
        loop {
            match self.receiver.try_recv() {
                Ok((key, generation, outcome)) => {
                    if self.pending.get(&key).map(|(pending_gen, _)| *pending_gen)
                        == Some(generation)
                    {
                        self.pending.remove(&key);
                        finished.push((key, outcome.correlation_id, outcome.result));
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
        finished
    }
}

impl<K, V> Drop for TaskCenter<K, V> {
    fn drop(&mut self) {
        for (_, (_, cancel)) in self.pending.drain() {
            cancel.cancel();
        }
    }
}

#[cfg(test)]
mod symbol_table_column_tests {
    use super::KernelSymbolTable;

    #[test]
    fn wfp_callout_symbol_matching_accepts_classify_notify_and_flow_delete() {
        let row = vec![
            "1".into(),
            "0xFFFF800000001000".into(),
            "-".into(),
            "0xFFFFF80000002000".into(),
            "0xFFFFF80000003000".into(),
            r"C:\Windows\System32\drivers\example.sys".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "Enabled".into(),
        ];
        assert_eq!(
            KernelSymbolTable::WfpCallouts.primary_address(&row),
            Some(0xFFFF_F800_0000_2000)
        );
        assert!(KernelSymbolTable::WfpCallouts.row_matches_address(&row, 0xFFFF_F800_0000_2000));
        assert!(KernelSymbolTable::WfpCallouts.row_matches_address(&row, 0xFFFF_F800_0000_3000));
        assert!(!KernelSymbolTable::WfpCallouts.row_matches_address(&row, 0xFFFF_F800_0000_1000));
    }

    #[test]
    fn symbol_table_columns_match_table_configuration() {
        let tables: serde_json::Value =
            serde_json::from_str(include_str!("../../assets/data/tables.json")).unwrap();
        let cases = [
            ("notifyCallbacks", KernelSymbolTable::NotifyCallbacks),
            ("notifyTimers", KernelSymbolTable::NotifyTimers),
            ("notifyWorkers", KernelSymbolTable::NotifyWorkers),
            ("notifySysThreads", KernelSymbolTable::NotifySysThreads),
            ("wfpCallouts", KernelSymbolTable::WfpCallouts),
            ("afd", KernelSymbolTable::NetDispatch(crate::windows::kernel::driver_control::KernelTable::Afd)),
            ("tdx", KernelSymbolTable::NetDispatch(crate::windows::kernel::driver_control::KernelTable::Tdx)),
            ("nsiproxy", KernelSymbolTable::NetDispatch(crate::windows::kernel::driver_control::KernelTable::NsiProxy)),
            ("tcpip", KernelSymbolTable::NetDispatch(crate::windows::kernel::driver_control::KernelTable::Tcpip)),
            ("ssdt", KernelSymbolTable::Ssdt),
            ("shadowSsdt", KernelSymbolTable::ShadowSsdt),
            ("ndis", KernelSymbolTable::Ndis),
        ];
        for (key, table) in cases {
            let headers: Vec<&str> = tables[key]["cols"]
                .as_array()
                .expect("table columns")
                .iter()
                .map(|col| col["t"].as_str().unwrap_or_default())
                .collect();
            assert!(
                table.address_column() < headers.len(),
                "{key} address column out of range"
            );
            assert!(
                table.path_column() < headers.len(),
                "{key} path column out of range"
            );
            assert!(
                table.symbol_column() < headers.len(),
                "{key} symbol column out of range"
            );
            assert!(
                headers[table.path_column()].contains("路径"),
                "{key} path column header drifted: {}",
                headers[table.path_column()]
            );
            let symbol_header = headers[table.symbol_column()];
            assert!(
                symbol_header.contains("符号") || symbol_header.contains("名称"),
                "{key} symbol column header drifted: {symbol_header}"
            );
        }
    }

    #[test]
    fn primary_address_uses_declared_column_for_other_tables() {
        let row = vec![
            "0xFFFFF80000001000".into(),
            "0xFFFFF80000002000".into(),
            r"C:\Windows\System32\ntoskrnl.exe".into(),
        ];
        assert_eq!(
            KernelSymbolTable::NotifyCallbacks.primary_address(&row),
            Some(0xFFFF_F800_0000_1000)
        );
        assert!(KernelSymbolTable::NotifyCallbacks.row_matches_address(&row, 0xFFFF_F800_0000_1000));
        assert!(!KernelSymbolTable::NotifyCallbacks.row_matches_address(&row, 0xFFFF_F800_0000_2000));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn dropping_task_center_cancels_pending_tokens() {
        let mut center: TaskCenter<u32, u32> = TaskCenter::new();
        let (tx, rx) = mpsc::channel();
        center.submit_cancellable(
            0,
            move |token| {
                let _ = tx.send(token.clone());
                let deadline = Instant::now() + Duration::from_secs(2);
                while !token.is_cancelled() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(5));
                }
                Ok(1)
            },
            None,
            false,
        );
        let token = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("task started");
        drop(center);
        let deadline = Instant::now() + Duration::from_secs(1);
        while !token.is_cancelled() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            token.is_cancelled(),
            "dropping TaskCenter should cancel pending tasks"
        );
    }

    #[test]
    fn replace_cancels_previous_task() {
        let mut center: TaskCenter<u32, u32> = TaskCenter::new();
        let started = Arc::new(AtomicBool::new(false));
        let cancelled = Arc::new(AtomicBool::new(false));
        let started_task = Arc::clone(&started);
        let cancelled_task = Arc::clone(&cancelled);
        center.submit_cancellable(
            0,
            move |token| {
                started_task.store(true, Ordering::Release);
                while !token.is_cancelled() {
                    std::thread::yield_now();
                }
                cancelled_task.store(true, Ordering::Release);
                Ok(0)
            },
            None,
            false,
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while !started.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(started.load(Ordering::Acquire), "first task did not start");
        center.submit_cancellable(0, |_| Ok(1), None, true);
        while !cancelled.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(
            cancelled.load(Ordering::Acquire),
            "previous task was not cancelled"
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut finished = Vec::new();
        while finished.is_empty() && Instant::now() < deadline {
            finished = center.poll();
            if finished.is_empty() {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(finished.len(), 1);
        assert!(matches!(&finished[0].2, Ok(1)));
    }
}
