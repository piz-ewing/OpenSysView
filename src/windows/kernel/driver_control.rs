//! 内核模式操作合集：所有需要内核权限的操作都通过 `DriverControl` 调用。
//! 当前预埋 `DriverControlStub`，所有操作返回权限不足错误，由外层输出到控制台。
//! 后续实现内核驱动时，只需替换 `DriverControlStub` 中对应方法的实现。

use crate::application::error::KernelError;
use crate::windows::kernel::drivers::{UnloadedDriverList, UnloadedDriverSource};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Condvar, LazyLock, Mutex};

/// 需要内核模式才能查询的数据表。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelTable {
    Hotkeys,
    NotifyCallbacks,
    NotifyFilters,
    NotifyMinifilters,
    NotifyTimers,
    NotifyWorkers,
    Ssdt,
    ShadowSsdt,
    Idt,
    Gdt,
    GuiMessageHooks,
    GuiEventHooks,
    GuiWindowTimers,
    GuiHandles,
    WfpFilters,
    WfpCallouts,
    Afd,
    Tdx,
    NsiProxy,
    Tcpip,
    Ndis,
    Spi,
    DebugCallbacks,
    DebugExceptions,
    MonitorEtw,
    MonitorCallback,
    MonitorIntercept,
    AddressTranslation,
    SystemHandles,
}

impl KernelTable {
    pub fn table_key(self) -> &'static str {
        match self {
            Self::Hotkeys => "hotkeys",
            Self::NotifyCallbacks => "notifyCallbacks",
            Self::NotifyFilters => "notifyFilters",
            Self::NotifyMinifilters => "notifyMinifilters",
            Self::NotifyTimers => "notifyTimers",
            Self::NotifyWorkers => "notifyWorkers",
            Self::Ssdt => "ssdt",
            Self::ShadowSsdt => "shadowSsdt",
            Self::Idt => "idt",
            Self::Gdt => "gdt",
            Self::GuiMessageHooks => "guiMsgHook",
            Self::GuiEventHooks => "guiEvtHook",
            Self::GuiWindowTimers => "guiWndTimer",
            Self::GuiHandles => "guiHandles",
            Self::WfpFilters => "wfpFilters",
            Self::WfpCallouts => "wfpCallouts",
            Self::Afd => "afd",
            Self::Tdx => "tdx",
            Self::NsiProxy => "nsiproxy",
            Self::Tcpip => "tcpip",
            Self::Ndis => "ndis",
            Self::Spi => "spi",
            Self::DebugCallbacks => "kdebugCallbacks",
            Self::DebugExceptions => "kdebugExceptions",
            Self::MonitorEtw => "monEtw",
            Self::MonitorCallback => "monCallback",
            Self::MonitorIntercept => "monIntercept",
            Self::AddressTranslation => "addrTrans",
            Self::SystemHandles => "kernelHandles",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Hotkeys => "hotkeys",
            Self::NotifyCallbacks => "notify callbacks",
            Self::NotifyFilters => "notify filters",
            Self::NotifyMinifilters => "minifilters",
            Self::NotifyTimers => "notify timers",
            Self::NotifyWorkers => "worker threads",
            Self::Ssdt => "SSDT",
            Self::ShadowSsdt => "ShadowSSDT",
            Self::Idt => "IDT",
            Self::Gdt => "GDT",
            Self::GuiMessageHooks => "message hooks",
            Self::GuiEventHooks => "event hooks",
            Self::GuiWindowTimers => "window timers",
            Self::GuiHandles => "GUI handles",
            Self::WfpFilters => "WFP filters",
            Self::WfpCallouts => "WFP callouts",
            Self::Afd => "AFD",
            Self::Tdx => "TDX",
            Self::NsiProxy => "NSI proxy",
            Self::Tcpip => "TCP/IP",
            Self::Ndis => "NDIS",
            Self::Spi => "SPI",
            Self::DebugCallbacks => "debug callbacks",
            Self::DebugExceptions => "debug exceptions",
            Self::MonitorEtw => "ETW monitor",
            Self::MonitorCallback => "callback monitor",
            Self::MonitorIntercept => "system intercept",
            Self::AddressTranslation => "address translation",
            Self::SystemHandles => "system handles",
        }
    }
}

/// 需要内核模式才能执行的操作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelAction {
    ViewTypeMethods,
    ViewProcessPageTable,
    SuspendSystemThread,
    ResumeSystemThread,
    ViewSystemThreadInfo,
    ViewSystemThreadStack,
    ReadDriverMemory,
    DumpDriverMemory,
    ScanDriverModuleMemory,
    EditDriverMemory,
    SaveDriverMemoryToFile,
    LocateDriverMemory,
    ViewDriverDevices,
    ViewDriverIoDispatch,
    DumpDriverPe,
    ProtectProcess,
    SetProcessProtection,
}

impl KernelAction {
    /// 与右键菜单文案一致的名称，用于提示和翻译查找。
    pub fn label(self) -> &'static str {
        match self {
            Self::ViewTypeMethods => "查看类型方法",
            Self::ViewProcessPageTable => "查看进程页表",
            Self::SuspendSystemThread => "挂起线程",
            Self::ResumeSystemThread => "恢复线程",
            Self::ViewSystemThreadInfo => "查看基本信息",
            Self::ViewSystemThreadStack => "查看线程栈",
            Self::ReadDriverMemory => "查看内存",
            Self::DumpDriverMemory => "Dump内存",
            Self::ScanDriverModuleMemory => "扫描模块内存",
            Self::EditDriverMemory => "内存编辑",
            Self::SaveDriverMemoryToFile => "转存到文件",
            Self::LocateDriverMemory => "定位内存",
            Self::ViewDriverDevices => "查看设备列表",
            Self::ViewDriverIoDispatch => "查看IO派遣函数",
            Self::DumpDriverPe => "转储驱动 PE...",
            Self::ProtectProcess => "保护进程",
            Self::SetProcessProtection => "修改保护级别",
        }
    }
}

/// 对内核回调项执行的操作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelCallbackAction {
    Remove,
    Disable,
    Enable,
}

/// GUI 钩子表的种类；移除钩子时按来源传递完整目标字段。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GuiHookKind {
    Message,
    Event,
    WindowTimer,
}

impl GuiHookKind {
    pub fn from_host(host: &str) -> Option<Self> {
        match host {
            "table-guiMsgHook" => Some(Self::Message),
            "table-guiEvtHook" => Some(Self::Event),
            "table-guiWndTimer" => Some(Self::WindowTimer),
            _ => None,
        }
    }
}

/// GUI 钩子操作的目标字段，由驱动层按种类解释。
#[allow(dead_code)]
pub struct GuiHookTarget<'a> {
    pub kind: GuiHookKind,
    pub handle: &'a str,
    pub hook_type: &'a str,
    pub event_min: &'a str,
    pub event_max: &'a str,
    pub address: &'a str,
    pub module: &'a str,
    pub pid: &'a str,
    pub thread_id: &'a str,
}

/// 系统回调页各表的内核操作类型（用于后台任务键与日志）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotifyAction {
    RemoveCallback,
    RemoveDebugCallback,
    RemoveExceptionCallback,
    DisableCallback,
    EnableCallback,
    DeleteFilter,
    DisableMinifilter,
    EnableMinifilter,
    RemoveTimer,
    RemoveHotkey,
    DisableWfpCallout,
    EnableWfpCallout,
    DeleteWfpCallout,
}

impl NotifyAction {
    pub fn label(self) -> &'static str {
        match self {
            Self::RemoveCallback | Self::RemoveDebugCallback | Self::RemoveExceptionCallback => {
                "移除回调"
            }
            Self::DisableCallback => "禁用回调",
            Self::EnableCallback => "启用回调",
            Self::DeleteFilter => "删除过滤器",
            Self::DisableMinifilter => "禁用过滤器",
            Self::EnableMinifilter => "启用过滤器",
            Self::RemoveTimer => "移除定时器",
            Self::RemoveHotkey => "删除热键",
            Self::DisableWfpCallout => "禁用 Callout",
            Self::EnableWfpCallout => "启用 Callout",
            Self::DeleteWfpCallout => "删除Callout",
        }
    }
}

pub trait DriverControl {
    fn get_unloaded_drivers(
        &self,
        source: UnloadedDriverSource,
    ) -> Result<UnloadedDriverList, KernelError>;
    fn clear_unloaded_driver_cache(&self, source: UnloadedDriverSource) -> Result<(), KernelError>;
    fn get_kernel_table(&self, table: KernelTable) -> Result<Vec<Vec<String>>, KernelError>;
    fn get_thread_ethread(&self, pid: u32, tid: u32) -> Result<Vec<Vec<String>>, KernelError>;
    /// 统一虚拟内存读取：`pid == 0` 为内核地址空间，`pid != 0` 为附加目标进程。
    fn read_memory(&self, pid: u32, address: u64, size: usize) -> Result<Vec<u8>, KernelError>;
    /// 统一虚拟内存写入：`pid == 0` 为内核地址空间，`pid != 0` 为附加目标进程。
    fn write_memory(&self, pid: u32, address: u64, data: &[u8]) -> Result<(), KernelError>;
    fn read_physical_memory(&self, address: u64, size: usize) -> Result<Vec<u8>, KernelError>;
    fn write_physical_memory(&self, address: u64, data: &[u8]) -> Result<(), KernelError>;
    fn kernel_action(&self, action: KernelAction, target: &str) -> Result<(), KernelError>;
    fn get_driver_devices(&self, driver: &str) -> Result<Vec<Vec<String>>, KernelError>;
    fn get_driver_io_dispatch(&self, driver: &str) -> Result<Vec<Vec<String>>, KernelError>;
    fn set_driver_dispatch_enabled(
        &self,
        driver: &str,
        function_code: &str,
        enabled: bool,
    ) -> Result<(), KernelError>;
    fn modify_kernel_callback(
        &self,
        action: KernelCallbackAction,
        entry: &str,
        callback_type: &str,
        extra: &str,
    ) -> Result<(), KernelError>;
    /// 移除内核调试打印回调（`RtlpDebugPrintCallbackList`）：按类型与回调入口定位。
    fn remove_debug_callback(&self, address: &str, callback_type: &str) -> Result<(), KernelError>;
    /// 移除内核异常/蓝屏回调（`KeBugCheck*CallbackListHead`）：按回调入口定位。
    fn remove_exception_callback(&self, address: &str) -> Result<(), KernelError>;
    fn delete_notify_filter(
        &self,
        object_name: &str,
        filter_type: &str,
        driver_path: &str,
        driver_object: &str,
    ) -> Result<(), KernelError>;
    fn set_minifilter_enabled(
        &self,
        name: &str,
        driver_path: &str,
        filter_object: &str,
        enabled: bool,
    ) -> Result<(), KernelError>;
    fn remove_kernel_timer(
        &self,
        callback_entry: &str,
        timer_type: &str,
        timer_object: &str,
        dpc_object: &str,
    ) -> Result<(), KernelError>;
    fn delete_kernel_hotkey(
        &self,
        name: &str,
        hotkey: &str,
        object_address: &str,
        hotkey_id: &str,
        handle: &str,
    ) -> Result<(), KernelError>;
    fn remove_gui_hook(&self, target: &GuiHookTarget<'_>) -> Result<(), KernelError>;
    /// 启用或禁用 WFP Callout（按 CalloutId / CalloutObject 定位）。
    fn set_wfp_callout_enabled(
        &self,
        callout_id: &str,
        callout_object: &str,
        driver_path: &str,
        enabled: bool,
    ) -> Result<(), KernelError>;
    /// 启用或禁用网络派遣表（AFD/TDX/NSProxy/TCPIP）中的派遣函数。
    fn set_network_dispatch_enabled(
        &self,
        table: KernelTable,
        driver: &str,
        function_code: &str,
        address: &str,
        address_reference: &str,
        enabled: bool,
    ) -> Result<(), KernelError>;
    /// 读取指定 NDIS Block 的详细属性（内核模式）。返回 `(字段, 值)` 列表。
    fn get_ndis_properties(
        &self,
        block_type: &str,
        block_address: &str,
        next_block: &str,
        related_block_object: &str,
        driver_path: &str,
        status: &str,
        interface_index: &str,
        name: &str,
    ) -> Result<Vec<(String, String)>, KernelError>;
    /// 删除 WFP Callout（按 CalloutId / CalloutObject 定位）。
    fn delete_wfp_callout(
        &self,
        callout_id: &str,
        callout_object: &str,
        driver_path: &str,
    ) -> Result<(), KernelError>;
    /// 启用或移除 Microsoft Defender 引擎进程创建拦截规则。
    fn set_defender_block_rules(&self, enabled: bool) -> Result<(), KernelError>;
}

struct DriverControlStub;

fn stub_permission_denied() -> KernelError {
    KernelError::KernelModeRequired
}

impl DriverControl for DriverControlStub {
    fn get_unloaded_drivers(
        &self,
        _source: UnloadedDriverSource,
    ) -> Result<UnloadedDriverList, KernelError> {
        Err(stub_permission_denied())
    }

    fn clear_unloaded_driver_cache(
        &self,
        _source: UnloadedDriverSource,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn get_kernel_table(&self, _table: KernelTable) -> Result<Vec<Vec<String>>, KernelError> {
        Err(stub_permission_denied())
    }

    fn get_thread_ethread(&self, _pid: u32, _tid: u32) -> Result<Vec<Vec<String>>, KernelError> {
        Err(stub_permission_denied())
    }

    fn read_memory(&self, _pid: u32, _address: u64, _size: usize) -> Result<Vec<u8>, KernelError> {
        Err(stub_permission_denied())
    }

    fn write_memory(&self, _pid: u32, _address: u64, _data: &[u8]) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn read_physical_memory(&self, _address: u64, _size: usize) -> Result<Vec<u8>, KernelError> {
        Err(stub_permission_denied())
    }

    fn write_physical_memory(&self, _address: u64, _data: &[u8]) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn kernel_action(&self, _action: KernelAction, _target: &str) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn get_driver_devices(&self, _driver: &str) -> Result<Vec<Vec<String>>, KernelError> {
        Err(stub_permission_denied())
    }

    fn get_driver_io_dispatch(&self, _driver: &str) -> Result<Vec<Vec<String>>, KernelError> {
        Err(stub_permission_denied())
    }

    fn set_driver_dispatch_enabled(
        &self,
        _driver: &str,
        _function_code: &str,
        _enabled: bool,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn modify_kernel_callback(
        &self,
        _action: KernelCallbackAction,
        _entry: &str,
        _callback_type: &str,
        _extra: &str,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn remove_debug_callback(
        &self,
        _address: &str,
        _callback_type: &str,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn remove_exception_callback(&self, _address: &str) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn delete_notify_filter(
        &self,
        _object_name: &str,
        _filter_type: &str,
        _driver_path: &str,
        _driver_object: &str,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn set_minifilter_enabled(
        &self,
        _name: &str,
        _driver_path: &str,
        _filter_object: &str,
        _enabled: bool,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn remove_kernel_timer(
        &self,
        _callback_entry: &str,
        _timer_type: &str,
        _timer_object: &str,
        _dpc_object: &str,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn delete_kernel_hotkey(
        &self,
        _name: &str,
        _hotkey: &str,
        _object_address: &str,
        _hotkey_id: &str,
        _handle: &str,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn remove_gui_hook(&self, _target: &GuiHookTarget<'_>) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn set_wfp_callout_enabled(
        &self,
        _callout_id: &str,
        _callout_object: &str,
        _driver_path: &str,
        _enabled: bool,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn set_network_dispatch_enabled(
        &self,
        _table: KernelTable,
        _driver: &str,
        _function_code: &str,
        _address: &str,
        _address_reference: &str,
        _enabled: bool,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn get_ndis_properties(
        &self,
        _block_type: &str,
        _block_address: &str,
        _next_block: &str,
        _related_block_object: &str,
        _driver_path: &str,
        _status: &str,
        _interface_index: &str,
        _name: &str,
    ) -> Result<Vec<(String, String)>, KernelError> {
        Err(stub_permission_denied())
    }

    fn delete_wfp_callout(
        &self,
        _callout_id: &str,
        _callout_object: &str,
        _driver_path: &str,
    ) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }

    fn set_defender_block_rules(&self, _enabled: bool) -> Result<(), KernelError> {
        Err(stub_permission_denied())
    }
}

struct DriverLifecycle {
    connected: AtomicBool,
    closing: AtomicBool,
    in_flight: AtomicUsize,
    state: Mutex<()>,
    drained: Condvar,
}

impl DriverLifecycle {
    fn new() -> Self {
        Self {
            connected: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            state: Mutex::new(()),
            drained: Condvar::new(),
        }
    }
}

static DRIVER_LIFECYCLE: LazyLock<DriverLifecycle> = LazyLock::new(DriverLifecycle::new);

struct DriverInFlightGuard;

impl Drop for DriverInFlightGuard {
    fn drop(&mut self) {
        let remaining = DRIVER_LIFECYCLE
            .in_flight
            .fetch_sub(1, Ordering::AcqRel)
            .saturating_sub(1);
        if remaining == 0 {
            let _guard = DRIVER_LIFECYCLE
                .state
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            DRIVER_LIFECYCLE.drained.notify_all();
        }
    }
}

/// 连接驱动。当前为 stub：仅建立连接状态，后续接入真实驱动时在此加载/打开设备并校验版本。
pub(crate) fn connect() -> Result<(), KernelError> {
    let mut guard = DRIVER_LIFECYCLE
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    while DRIVER_LIFECYCLE.closing.load(Ordering::Acquire)
        || DRIVER_LIFECYCLE.in_flight.load(Ordering::Acquire) != 0
    {
        guard = DRIVER_LIFECYCLE
            .drained
            .wait(guard)
            .unwrap_or_else(|error| error.into_inner());
    }
    DRIVER_LIFECYCLE.closing.store(false, Ordering::Release);
    DRIVER_LIFECYCLE.connected.store(true, Ordering::Release);
    Ok(())
}

/// 标记驱动进入关闭流程，阻止新的 IOCTL 进入；排空由 `disconnect_and_unload` 完成。
pub(crate) fn request_disconnect() {
    DRIVER_LIFECYCLE.closing.store(true, Ordering::Release);
}

/// 是否仍使用内置 stub 后端；接入真实驱动时改为 `false` 并替换 `backend()`。
const STUB_DRIVER_BACKEND: bool = true;

pub(crate) fn driver_available() -> bool {
    !STUB_DRIVER_BACKEND
}

/// 当前后端实现的唯一工厂；接入真实驱动时只需替换此函数并关闭 `STUB_DRIVER_BACKEND`。
fn backend() -> DriverControlStub {
    DriverControlStub
}

fn invoke_driver<R>(
    require_connected: bool,
    f: impl FnOnce(&dyn DriverControl) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    // 真实后端下所有入口都要求已连接；仅 stub 模式保留 KernelModeRequired 语义。
    let require_connected = require_connected || !STUB_DRIVER_BACKEND;
    if require_connected && !DRIVER_LIFECYCLE.connected.load(Ordering::Acquire) {
        return Err(KernelError::DriverNotConnected);
    }
    if DRIVER_LIFECYCLE.closing.load(Ordering::Acquire) {
        return Err(KernelError::DriverClosing);
    }
    DRIVER_LIFECYCLE.in_flight.fetch_add(1, Ordering::AcqRel);
    let _guard = DriverInFlightGuard;
    if require_connected && !DRIVER_LIFECYCLE.connected.load(Ordering::Acquire) {
        return Err(KernelError::DriverNotConnected);
    }
    if DRIVER_LIFECYCLE.closing.load(Ordering::Acquire) {
        return Err(KernelError::DriverClosing);
    }
    f(&backend())
}

/// 内核模式内存操作入口：要求驱动已连接并受在途 IOCTL 保护。
pub(crate) fn with_driver<R>(
    f: impl FnOnce(&dyn DriverControl) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    invoke_driver(true, f)
}

/// 普通内核控制操作统一入口：保留 stub 模式下各方法的 `KernelModeRequired` 语义，
/// 同时始终参与关闭检查与在途计数，所有 UI/MCP/服务调用都应经过这里。
pub(crate) fn call_driver<R>(
    f: impl FnOnce(&dyn DriverControl) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    invoke_driver(false, f)
}

/// 等待所有在途 IOCTL 完成后再卸载驱动（当前 stub 无实际卸载动作）。
pub(crate) fn disconnect_and_unload() -> Result<(), KernelError> {
    DRIVER_LIFECYCLE.closing.store(true, Ordering::Release);
    let mut guard = DRIVER_LIFECYCLE
        .state
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    while DRIVER_LIFECYCLE.in_flight.load(Ordering::Acquire) != 0 {
        guard = DRIVER_LIFECYCLE
            .drained
            .wait(guard)
            .unwrap_or_else(|error| error.into_inner());
    }
    DRIVER_LIFECYCLE.connected.store(false, Ordering::Release);
    DRIVER_LIFECYCLE.closing.store(false, Ordering::Release);
    DRIVER_LIFECYCLE.drained.notify_all();
    Ok(())
}
