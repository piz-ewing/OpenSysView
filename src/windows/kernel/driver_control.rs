//! 内核模式操作合集：所有需要内核权限的操作都通过 `DriverControl` 调用。
//! 当前唯一后端为 `FltDriverControl`，经过滤驱动通信端口与内核驱动交互。

use crate::application::error::KernelError;
use crate::windows::kernel::drivers::{UnloadedDriverList, UnloadedDriverSource};
use crate::windows::process::process_details::module_dos_path;
#[cfg(test)]
use crate::windows::process::process_details::VersionInfo;
#[cfg(test)]
use std::collections::HashMap;

/// 需要内核模式才能查询的数据表。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelTable {
    Hotkeys,
    NotifyCallbacks,
    ObjectCallbacks,
    NotifyFilters,
    NotifyMinifilters,
    MinifilterOperations,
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
    SystemHandles,
}

impl KernelTable {
    pub fn table_key(self) -> &'static str {
        match self {
            Self::Hotkeys => "hotkeys",
            Self::NotifyCallbacks => "notifyCallbacks",
            Self::ObjectCallbacks => "objectCallbacks",
            Self::NotifyFilters => "notifyFilters",
            Self::NotifyMinifilters => "notifyMinifilters",
            Self::MinifilterOperations => "minifilterOps",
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
            Self::SystemHandles => "kernelHandles",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Hotkeys => "hotkeys",
            Self::NotifyCallbacks => "notify callbacks",
            Self::ObjectCallbacks => "object callbacks",
            Self::NotifyFilters => "notify filters",
            Self::NotifyMinifilters => "minifilters",
            Self::MinifilterOperations => "minifilter operations",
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
    ViewDriverDevices,
    ViewDriverIoDispatch,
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
            Self::ViewDriverDevices => "查看设备列表",
            Self::ViewDriverIoDispatch => "查看IO派遣函数",
            Self::SetProcessProtection => "修改保护级别",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KernelActionTarget {
    ObjectType(String),
    PageTable { pid: u32, address: u64 },
    Thread { tid: u32 },
    Driver(String),
    ProcessProtection { pid: u32, raw: u8 },
}

/// 对内核回调项执行的操作。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelCallbackAction {
    Remove,
    Disable,
    Enable,
}

/// 系统回调表里的回调类型；由 UI/MCP 边界转换，后端不再解析展示文案。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotifyCallbackKind {
    Process,
    Thread,
    LoadImage,
    Registry,
}

impl NotifyCallbackKind {
    pub fn from_label(label: &str) -> Result<Self, KernelError> {
        match label.trim().to_ascii_lowercase().as_str() {
            "processnotify" => Ok(Self::Process),
            "threadnotify" => Ok(Self::Thread),
            "loadimagenotify" => Ok(Self::LoadImage),
            "registrynotify" => Ok(Self::Registry),
            other => Err(KernelError::Protocol(format!(
                "unknown callback type `{other}`"
            ))),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Process => "ProcessNotify",
            Self::Thread => "ThreadNotify",
            Self::LoadImage => "LoadImageNotify",
            Self::Registry => "RegistryNotify",
        }
    }

    fn control_kind(self) -> u32 {
        match self {
            Self::Process => opensysview_proto::kernel_control_kind::PROCESS_NOTIFY,
            Self::Thread => opensysview_proto::kernel_control_kind::THREAD_NOTIFY,
            Self::LoadImage => opensysview_proto::kernel_control_kind::LOAD_IMAGE_NOTIFY,
            Self::Registry => opensysview_proto::kernel_control_kind::REGISTRY_NOTIFY,
        }
    }
}

/// 内核回调控制目标：结构化的类型、入口与注册表 cookie。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelCallbackTarget<'a> {
    pub kind: NotifyCallbackKind,
    pub entry: &'a str,
    pub cookie: Option<u64>,
}

/// 调试回调种类。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DebugCallbackKind {
    BugCheck,
    BugCheckReason,
}

impl DebugCallbackKind {
    pub fn from_label(label: &str) -> Result<Self, KernelError> {
        match label.trim().to_ascii_lowercase().as_str() {
            "bugcheck" => Ok(Self::BugCheck),
            "bugcheckreason" | "reason" => Ok(Self::BugCheckReason),
            other => Err(KernelError::Protocol(format!(
                "unknown debug callback type `{other}`"
            ))),
        }
    }
}

/// 旧式通知过滤器类型。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NotifyFilterKind {
    MiniFilter,
    Legacy,
}

impl NotifyFilterKind {
    pub fn from_label(label: &str) -> Result<Self, KernelError> {
        let normalized = label.trim().to_ascii_lowercase();
        if normalized.contains("mini") {
            return Ok(Self::MiniFilter);
        }
        if matches!(
            normalized.as_str(),
            "fsfilter" | "fsfiltercb" | "legacy" | "legacyfilter"
        ) {
            return Ok(Self::Legacy);
        }
        Err(KernelError::Protocol(format!(
            "unknown filter type `{label}`"
        )))
    }
}

/// 内核定时器种类。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KernelTimerKind {
    Dpc,
    IoTimer,
    Timer,
}

impl KernelTimerKind {
    pub fn from_label(label: &str) -> Result<Self, KernelError> {
        match label.trim().to_ascii_lowercase().as_str() {
            "dpc" => Ok(Self::Dpc),
            "iotimer" => Ok(Self::IoTimer),
            "timer" | "ktimer" => Ok(Self::Timer),
            other => Err(KernelError::Protocol(format!(
                "unknown timer type `{other}`"
            ))),
        }
    }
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
    RemoveObjectCallback,
    DisableObjectCallback,
    EnableObjectCallback,
    DisableNdisFilter,
    EnableNdisFilter,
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
            Self::RemoveObjectCallback => "移除对象回调",
            Self::DisableObjectCallback => "禁用对象回调",
            Self::EnableObjectCallback => "启用对象回调",
            Self::DisableNdisFilter => "禁用 NDIS 过滤器",
            Self::EnableNdisFilter => "启用 NDIS 过滤器",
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
    fn query_process_memory_map(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessMemoryMapEntry>, KernelError>;
    fn query_process_vad(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessVadEntry>, KernelError>;
    fn query_process_handles(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessHandlesEntry>, KernelError>;
    fn query_system_handles(
        &self,
        cursor: u32,
        limit: u32,
        pid: u32,
        refresh: bool,
    ) -> Result<
        (
            opensysview_proto::SystemHandlesHeader,
            Vec<opensysview_proto::SystemHandlesEntry>,
        ),
        KernelError,
    >;
    fn translate_virtual_address(
        &self,
        pid: u32,
        address: u64,
    ) -> Result<
        (
            opensysview_proto::TranslateResponse,
            Vec<opensysview_proto::TranslateLevel>,
        ),
        KernelError,
    >;
    fn kernel_action(
        &self,
        action: KernelAction,
        target: &KernelActionTarget,
    ) -> Result<(), KernelError>;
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
        target: &KernelCallbackTarget<'_>,
    ) -> Result<(), KernelError>;
    /// 移除内核调试打印回调（`RtlpDebugPrintCallbackList`）：按类型与回调入口定位。
    fn remove_debug_callback(
        &self,
        address: &str,
        callback_kind: DebugCallbackKind,
    ) -> Result<(), KernelError>;
    /// 移除内核异常/蓝屏回调（`KeBugCheck*CallbackListHead`）：按回调入口定位。
    fn remove_exception_callback(&self, address: &str) -> Result<(), KernelError>;
    fn delete_notify_filter(
        &self,
        object_name: &str,
        filter_kind: NotifyFilterKind,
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
        timer_kind: KernelTimerKind,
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
    fn set_ndis_filter_bypassed(
        &self,
        block_type: &str,
        block_address: &str,
        driver_path: &str,
        bypassed: bool,
    ) -> Result<(), KernelError>;
    /// 删除 WFP Callout（按 CalloutId / CalloutObject 定位）。
    fn delete_wfp_callout(
        &self,
        callout_id: &str,
        callout_object: &str,
        driver_path: &str,
    ) -> Result<(), KernelError>;
    /// 启用或移除 Microsoft Defender 引擎进程创建拦截规则。
    fn set_defender_block_rules(&self, enabled: bool) -> Result<(), KernelError>;
    /// 查询对象类型的方法表（Dump/Open/Close/Delete/Parse/Security/QueryName/OkayToClose）。
    fn query_object_type_methods(
        &self,
        object_type: &str,
    ) -> Result<opensysview_proto::ObjectTypeMethodsResponse, KernelError>;
    /// 启用或禁用对象回调表项（按 OBJECT_TYPE 回调节点地址定位）。
    fn set_object_callback_enabled(&self, entry: &str, enabled: bool) -> Result<(), KernelError>;
    /// 通过 ObUnRegisterCallbacks 移除对象回调注册句柄（会同时移除同批注册的所有回调）。
    fn remove_object_callback(&self, handle: &str, entry: &str) -> Result<(), KernelError>;
    fn get_thread_details(
        &self,
        pid: u32,
        tid: u32,
    ) -> Result<opensysview_proto::ThreadDetailsResponse, KernelError>;
    fn force_delete_file(&self, path: &str) -> Result<(), KernelError>;
    fn enable_file_monitoring(
        &self,
    ) -> Result<opensysview_proto::EnableFileMonitoringResponse, KernelError>;
    fn send_protocol(&self, opcode_value: u32, payload: &[u8]) -> Result<Vec<u8>, KernelError>;
    fn query_offset_manifest(
        &self,
    ) -> Result<
        (
            opensysview_proto::OffsetManifestHeader,
            Vec<opensysview_proto::OffsetSlotDescriptor>,
        ),
        KernelError,
    >;
    fn query_offset_context(
        &self,
        module_mask: u32,
    ) -> Result<
        (
            opensysview_proto::OffsetContextHeader,
            Vec<opensysview_proto::OffsetModuleContext>,
        ),
        KernelError,
    >;
    fn bind_module_offsets(
        &self,
        module_id: u32,
        schema_version: u32,
        fingerprint: &opensysview_proto::ModuleFingerprint,
        entries: &[opensysview_proto::BindOffsetEntry],
    ) -> Result<opensysview_proto::BindModuleOffsetsResponse, KernelError>;
    fn query_process_summary(
        &self,
        pid: u32,
    ) -> Result<opensysview_proto::ProcessSummaryResponse, KernelError>;
    fn query_process_token(&self, pid: u32) -> Result<Vec<u8>, KernelError>;
    fn query_process_token_summary(&self, pid: u32) -> Result<Vec<u8>, KernelError>;
    fn query_process_modules(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessModuleEntry>, KernelError>;
    fn query_process_protection(
        &self,
        pid: u32,
    ) -> Result<opensysview_proto::ProcessProtectionResponse, KernelError>;
    fn query_thread_context(
        &self,
        pid: u32,
        tid: u32,
    ) -> Result<opensysview_proto::ThreadContextResponse, KernelError>;
    fn query_thread_unwind(
        &self,
        pid: u32,
        tid: u32,
    ) -> Result<opensysview_proto::ThreadUnwindResponse, KernelError>;
}

struct FltDriverControl;

fn ensure_unloaded_driver_offsets(
    source: UnloadedDriverSource,
) -> Result<(), KernelError> {
    let module_id = match source {
        UnloadedDriverSource::MmUnloadedDrivers
        | UnloadedDriverSource::PiDdbcCacheTable => opensysview_proto::offset_module::NTOSKRNL,
        UnloadedDriverSource::KernelHashBucketList
        | UnloadedDriverSource::PeProcessHashBucketList => opensysview_proto::offset_module::CI,
    };
    crate::windows::kernel::offsets::ensure_module_offsets(module_id)?;
    Ok(())
}

impl DriverControl for FltDriverControl {
    fn get_unloaded_drivers(
        &self,
        source: UnloadedDriverSource,
    ) -> Result<UnloadedDriverList, KernelError> {
        ensure_unloaded_driver_offsets(source)?;
        let source_id = source.protocol_id();
        let mut rows = Vec::new();
        let mut cursor = 0u32;
        for _ in 0..1024 {
            let (header, page) = crate::windows::kernel::flt_client::query_unloaded_drivers_page(
                source_id, cursor, 64,
            )?;
            rows.extend(page);
            if header.next_cursor == 0 || rows.len() >= header.total_rows as usize {
                break;
            }
            cursor = header.next_cursor;
        }
        let row_classes: Vec<Option<&'static str>> = vec![None; rows.len()];
        Ok(UnloadedDriverList { rows, row_classes })
    }

    fn clear_unloaded_driver_cache(&self, source: UnloadedDriverSource) -> Result<(), KernelError> {
        ensure_unloaded_driver_offsets(source)?;
        crate::windows::kernel::flt_client::clear_unloaded_driver_cache(source.protocol_id())
    }

    fn get_kernel_table(&self, table: KernelTable) -> Result<Vec<Vec<String>>, KernelError> {
        if table == KernelTable::SystemHandles {
            let (_, rows) =
                query_system_handles_rows(0, 0, SYSTEM_HANDLES_TABLE_LIMIT)?;
            return Ok(rows);
        }
        ensure_kernel_table_offsets(table)?;
        let Some(table_id) = kernel_table_id(table) else {
            return Err(KernelError::Protocol(format!(
                "kernel table {:?} has no driver table id",
                table
            )));
        };
        let mut rows = crate::windows::kernel::flt_client::query_all_table(table_id)?;
        enrich_module_table_rows(table, &mut rows);
        Ok(rows)
    }

    fn get_thread_ethread(&self, pid: u32, tid: u32) -> Result<Vec<Vec<String>>, KernelError> {
        let details = self.get_thread_details(pid, tid)?;
        Ok(thread_ethread_rows(&details))
    }

    fn read_memory(&self, pid: u32, address: u64, size: usize) -> Result<Vec<u8>, KernelError> {
        crate::windows::kernel::flt_client::read_memory(pid, address, size)
    }

    fn write_memory(&self, pid: u32, address: u64, data: &[u8]) -> Result<(), KernelError> {
        crate::windows::kernel::flt_client::write_memory(pid, address, data)
    }

    fn read_physical_memory(&self, address: u64, size: usize) -> Result<Vec<u8>, KernelError> {
        crate::windows::kernel::flt_client::read_physical_memory(address, size)
    }

    fn write_physical_memory(&self, address: u64, data: &[u8]) -> Result<(), KernelError> {
        crate::windows::kernel::flt_client::write_physical_memory(address, data)
    }

    fn query_process_memory_map(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessMemoryMapEntry>, KernelError> {
        crate::windows::kernel::flt_client::query_process_memory_map(pid)
    }

    fn query_process_vad(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessVadEntry>, KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NTOSKRNL,
        )?;
        crate::windows::kernel::flt_client::query_process_vad(pid)
    }

    fn query_process_handles(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessHandlesEntry>, KernelError> {
        crate::windows::kernel::flt_client::query_process_handles(pid)
    }

    fn query_system_handles(
        &self,
        cursor: u32,
        limit: u32,
        pid: u32,
        refresh: bool,
    ) -> Result<
        (
            opensysview_proto::SystemHandlesHeader,
            Vec<opensysview_proto::SystemHandlesEntry>,
        ),
        KernelError,
    > {
        crate::windows::kernel::flt_client::query_system_handles(cursor, limit, pid, refresh)
    }

    fn translate_virtual_address(
        &self,
        pid: u32,
        address: u64,
    ) -> Result<
        (
            opensysview_proto::TranslateResponse,
            Vec<opensysview_proto::TranslateLevel>,
        ),
        KernelError,
    > {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NTOSKRNL,
        )?;
        crate::windows::kernel::flt_client::translate(pid, address)
    }

    fn kernel_action(
        &self,
        action: KernelAction,
        target: &KernelActionTarget,
    ) -> Result<(), KernelError> {
        let invalid_target = || KernelError::Protocol("kernel action target mismatch".into());
        match action {
            KernelAction::SetProcessProtection => {
                let KernelActionTarget::ProcessProtection { pid, raw } = target else {
                    return Err(invalid_target());
                };
                let response =
                    crate::windows::kernel::flt_client::set_process_protection(*pid, *raw)?;
                if response.pid != *pid || response.current != *raw as u32 {
                    return Err(KernelError::Protocol(format!(
                        "set process protection mismatch: pid={} current={:#x}",
                        response.pid, response.current
                    )));
                }
                Ok(())
            }
            KernelAction::ViewTypeMethods => {
                let KernelActionTarget::ObjectType(object_type) = target else {
                    return Err(invalid_target());
                };
                self.query_object_type_methods(object_type)?;
                Ok(())
            }
            KernelAction::ViewProcessPageTable => {
                let KernelActionTarget::PageTable { pid, address } = target else {
                    return Err(invalid_target());
                };
                self.translate_virtual_address(*pid, *address)?;
                Ok(())
            }
            KernelAction::SuspendSystemThread | KernelAction::ResumeSystemThread => {
                let KernelActionTarget::Thread { tid } = target else {
                    return Err(invalid_target());
                };
                let suspend = matches!(action, KernelAction::SuspendSystemThread);
                let control_action = if suspend {
                    opensysview_proto::kernel_control_action::SUSPEND_THREAD
                } else {
                    opensysview_proto::kernel_control_action::RESUME_THREAD
                };
                let response = send_kernel_control(control_action, 0, *tid as u64, 0)?;
                require_control_detail(&response, 
                        "driver reported no thread suspend state change".into(),
                    )?;
                Ok(())
            }
            KernelAction::ViewSystemThreadInfo => {
                let KernelActionTarget::Thread { tid } = target else {
                    return Err(invalid_target());
                };
                let details = self.get_thread_details(0, *tid)?;
                if details.tid != *tid {
                    return Err(KernelError::Protocol(
                        "thread details response tid mismatch".into(),
                    ));
                }
                Ok(())
            }
            KernelAction::ViewSystemThreadStack => {
                let KernelActionTarget::Thread { tid } = target else {
                    return Err(invalid_target());
                };
                crate::windows::kernel::offsets::ensure_module_offsets(
                    opensysview_proto::offset_module::NTOSKRNL,
                )?;
                let unwind = crate::windows::kernel::flt_client::query_thread_unwind(0, *tid)?;
                if unwind.frame_count as usize > unwind.frames.len() {
                    return Err(KernelError::Protocol(
                        "thread unwind response frame count out of range".into(),
                    ));
                }
                Ok(())
            }
            KernelAction::ViewDriverDevices => {
                let KernelActionTarget::Driver(driver) = target else {
                    return Err(invalid_target());
                };
                self.get_driver_devices(driver)?;
                Ok(())
            }
            KernelAction::ViewDriverIoDispatch => {
                let KernelActionTarget::Driver(driver) = target else {
                    return Err(invalid_target());
                };
                self.get_driver_io_dispatch(driver)?;
                Ok(())
            }
        }
    }

    fn get_driver_devices(&self, driver: &str) -> Result<Vec<Vec<String>>, KernelError> {
        crate::windows::kernel::flt_client::driver_info_rows(
            opensysview_proto::opcode::GET_DRIVER_DEVICES,
            driver,
        )
    }

    fn get_driver_io_dispatch(&self, driver: &str) -> Result<Vec<Vec<String>>, KernelError> {
        let mut rows = crate::windows::kernel::flt_client::driver_info_rows(
            opensysview_proto::opcode::GET_DRIVER_IO_DISPATCH,
            driver,
        )?;
        use crate::domain::kernel_columns::drv_dispatch;
        enrich_table_rows(
            &mut rows,
            drv_dispatch::DRIVER_PATH,
            drv_dispatch::COMPANY,
            drv_dispatch::DESCRIPTION,
        );
        Ok(rows)
    }

    fn set_driver_dispatch_enabled(
        &self,
        driver: &str,
        function_code: &str,
        enabled: bool,
    ) -> Result<(), KernelError> {
        if !function_code
            .trim()
            .to_ascii_uppercase()
            .starts_with("IRP_MJ_")
        {
            return Err(KernelError::Protocol(format!(
                "invalid driver dispatch function code `{function_code}`; expected IRP_MJ_*"
            )));
        }
        let rows = crate::windows::kernel::flt_client::driver_info_rows(
            opensysview_proto::opcode::GET_DRIVER_IO_DISPATCH,
            driver,
        )?;
        use crate::domain::kernel_columns::drv_dispatch;
        let row = rows
            .iter()
            .find(|row| {
                row.get(drv_dispatch::FUNCTION_CODE)
                    .is_some_and(|name| name.trim().eq_ignore_ascii_case(function_code.trim()))
            })
            .ok_or_else(|| KernelError::Protocol("dispatch function not found".into()))?;
        let pointer = parse_required_hex(
            row.get(drv_dispatch::ADDRESS).map(String::as_str).unwrap_or(""),
            "dispatch pointer",
        )?;
        let slot = parse_required_hex(
            row.get(drv_dispatch::ADDRESS_REFERENCE)
                .map(String::as_str)
                .unwrap_or(""),
            "dispatch slot",
        )?;
        let response = send_kernel_control(
            if enabled {
                opensysview_proto::kernel_control_action::ENABLE_DISPATCH
            } else {
                opensysview_proto::kernel_control_action::DISABLE_DISPATCH
            },
            0,
            slot,
            if enabled { 0 } else { pointer },
        )?;
        require_control_detail(&response, if enabled {
                "dispatch entry was not tracked as disabled".into()
            } else {
                "dispatch entry was already disabled".into()
            })?;
        Ok(())
    }

    fn modify_kernel_callback(
        &self,
        action: KernelCallbackAction,
        callback_target: &KernelCallbackTarget<'_>,
    ) -> Result<(), KernelError> {
        let (kind, target, auxiliary) = callback_control_fields(callback_target)?;
        let action_code = match action {
            KernelCallbackAction::Remove => {
                opensysview_proto::kernel_control_action::REMOVE_NOTIFY_CALLBACK
            }
            KernelCallbackAction::Disable => {
                opensysview_proto::kernel_control_action::DISABLE_NOTIFY_CALLBACK
            }
            KernelCallbackAction::Enable => {
                opensysview_proto::kernel_control_action::ENABLE_NOTIFY_CALLBACK
            }
        };
        let response = send_kernel_control(action_code, kind, target, auxiliary)?;
        match action {
            KernelCallbackAction::Remove => {
                require_control_detail(&response, 
                        "driver reported no callback removed".into(),
                    )?;
            }
            KernelCallbackAction::Disable => {
                if response.detail > 1 {
                    return Err(KernelError::Protocol(
                        "driver returned an invalid callback state".into(),
                    ));
                }
            }
            KernelCallbackAction::Enable => match response.detail {
                1 => {}
                2 => {
                    return Err(KernelError::Protocol(
                        "callback host module is no longer loaded; cached callback discarded"
                            .into(),
                    ));
                }
                _ => {
                    return Err(KernelError::Protocol(
                        "driver reported no callback enabled".into(),
                    ));
                }
            },
        }
        Ok(())
    }

    fn remove_debug_callback(
        &self,
        address: &str,
        callback_kind: DebugCallbackKind,
    ) -> Result<(), KernelError> {
        let target = crate::domain::common::parse_hex_u64(address.trim())
            .filter(|value| *value != 0)
            .ok_or_else(|| KernelError::Protocol("invalid debug callback address".into()))?;
        let kind = match callback_kind {
            DebugCallbackKind::BugCheck => {
                opensysview_proto::kernel_control_kind::BUGCHECK_CALLBACK
            }
            DebugCallbackKind::BugCheckReason => {
                opensysview_proto::kernel_control_kind::BUGCHECK_REASON_CALLBACK
            }
        };
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::REMOVE_DEBUG_CALLBACK,
            kind,
            target,
            0,
        )?;
        require_control_detail(&response, 
                "driver reported no debug callback removed".into(),
            )?;
        Ok(())
    }

    fn remove_exception_callback(&self, address: &str) -> Result<(), KernelError> {
        let target = crate::domain::common::parse_hex_u64(address.trim())
            .filter(|value| *value != 0)
            .ok_or_else(|| KernelError::Protocol("invalid exception callback address".into()))?;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::REMOVE_DEBUG_CALLBACK,
            opensysview_proto::kernel_control_kind::BUGCHECK_REASON_CALLBACK,
            target,
            0,
        )?;
        require_control_detail(&response, 
                "driver reported no exception callback removed".into(),
            )?;
        Ok(())
    }

    fn delete_notify_filter(
        &self,
        object_name: &str,
        filter_kind: NotifyFilterKind,
        driver_path: &str,
        driver_object: &str,
    ) -> Result<(), KernelError> {
        if filter_kind == NotifyFilterKind::MiniFilter {
            let name = driver_path
                .trim()
                .rsplit(['\\', '/'])
                .next()
                .map(|value| value.trim_end_matches(".sys"))
                .filter(|value| !value.is_empty())
                .or_else(|| {
                    let trimmed = object_name.trim();
                    (!trimmed.is_empty()).then_some(trimmed)
                })
                .ok_or_else(|| KernelError::Protocol("invalid minifilter name".into()))?;
            return self.set_minifilter_enabled(name, driver_path, "", false);
        }
        let driver_object = parse_required_hex(driver_object, "driver object")?;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::DELETE_LEGACY_FILTER,
            0,
            driver_object,
            0,
        )?;
        require_control_detail(&response, 
                "driver reported no legacy filter removed".into(),
            )?;
        Ok(())
    }

    fn set_minifilter_enabled(
        &self,
        name: &str,
        _driver_path: &str,
        filter_object: &str,
        enabled: bool,
    ) -> Result<(), KernelError> {
        if enabled {
            crate::windows::kernel::flt_client::minifilter_control(
                opensysview_proto::minifilter_action::ENABLE,
                Some(name.trim()),
                0,
            )?;
            Ok(())
        } else {
            crate::windows::kernel::offsets::ensure_module_offsets(
                opensysview_proto::offset_module::FLTMGR,
            )?;
            let object = parse_required_hex(filter_object, "minifilter object")?;
            crate::windows::kernel::flt_client::minifilter_control(
                opensysview_proto::minifilter_action::DISABLE,
                Some(name.trim()),
                object,
            )?;
            Ok(())
        }
    }

    fn remove_kernel_timer(
        &self,
        _callback_entry: &str,
        timer_kind: KernelTimerKind,
        timer_object: &str,
        dpc_object: &str,
    ) -> Result<(), KernelError> {
        let (kind, target, auxiliary) = match timer_kind {
            KernelTimerKind::Dpc => {
                let dpc = parse_required_hex(dpc_object, "dpc object")?;
                (opensysview_proto::kernel_control_kind::DPC, dpc, 0)
            }
            KernelTimerKind::IoTimer => {
                let timer = parse_required_hex(timer_object, "IO timer object")?;
                let device = parse_optional_hex(dpc_object)?;
                (
                    opensysview_proto::kernel_control_kind::IO_TIMER,
                    timer,
                    device.unwrap_or(0),
                )
            }
            KernelTimerKind::Timer => {
                let timer = parse_required_hex(timer_object, "timer object")?;
                let dpc = parse_optional_hex(dpc_object)?;
                (
                    opensysview_proto::kernel_control_kind::KTIMER,
                    timer,
                    dpc.unwrap_or(0),
                )
            }
        };
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::REMOVE_KERNEL_TIMER,
            kind,
            target,
            auxiliary,
        )?;
        require_control_detail(&response, 
                "driver reported timer was not active".into(),
            )?;
        Ok(())
    }

    fn delete_kernel_hotkey(
        &self,
        _name: &str,
        _hotkey: &str,
        object_address: &str,
        _hotkey_id: &str,
        _handle: &str,
    ) -> Result<(), KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::WIN32KFULL,
        )?;
        let object = parse_required_hex(object_address, "hotkey object")?;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::REMOVE_HOTKEY,
            0,
            object,
            0,
        )?;
        require_control_detail(&response, 
                "driver reported no hotkey removed".into(),
            )?;
        Ok(())
    }

    fn remove_gui_hook(&self, target: &GuiHookTarget<'_>) -> Result<(), KernelError> {
        use opensysview_proto::offset_module;
        crate::windows::kernel::offsets::ensure_module_offsets(offset_module::WIN32KFULL)?;
        crate::windows::kernel::offsets::ensure_module_offsets(offset_module::WIN32KBASE)?;
        let (kind, object) = match target.kind {
            GuiHookKind::Message => (
                opensysview_proto::kernel_control_kind::GUI_MESSAGE_HOOK,
                parse_required_hex(target.handle, "GUI message hook handle")?,
            ),
            GuiHookKind::Event => (
                opensysview_proto::kernel_control_kind::GUI_EVENT_HOOK,
                parse_required_hex(target.handle, "GUI event hook handle")?,
            ),
            GuiHookKind::WindowTimer => (
                opensysview_proto::kernel_control_kind::GUI_WINDOW_TIMER,
                parse_required_hex(target.handle, "window timer object")?,
            ),
        };
        let auxiliary = crate::domain::common::parse_hex_u64(target.pid.trim()).unwrap_or(0);
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::REMOVE_GUI_HOOK,
            kind,
            object,
            auxiliary,
        )?;
        require_control_detail(&response, 
                "driver reported no GUI object removed".into(),
            )?;
        Ok(())
    }

    fn set_wfp_callout_enabled(
        &self,
        callout_id: &str,
        callout_object: &str,
        _driver_path: &str,
        enabled: bool,
    ) -> Result<(), KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NETIO,
        )?;
        let id = callout_id
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|value| *value != 0)
            .ok_or_else(|| KernelError::Protocol("invalid WFP callout id".into()))?;
        let entry = parse_required_hex(callout_object, "WFP callout object")?;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::SET_WFP_CALLOUT_ENABLED,
            u32::from(enabled),
            u64::from(id),
            entry,
        )?;
        require_control_detail(&response, 
                "driver reported no WFP callout state change".into(),
            )?;
        Ok(())
    }

    fn set_network_dispatch_enabled(
        &self,
        table: KernelTable,
        _driver: &str,
        function_code: &str,
        address: &str,
        address_reference: &str,
        enabled: bool,
    ) -> Result<(), KernelError> {
        if !matches!(
            table,
            KernelTable::Afd | KernelTable::Tdx | KernelTable::NsiProxy | KernelTable::Tcpip
        ) || !function_code
            .trim()
            .to_ascii_uppercase()
            .starts_with("IRP_MJ_")
        {
            return Err(KernelError::Protocol(format!(
                "invalid network dispatch target `{}` / `{function_code}`; expected AFD/TDX/NSI/TCPIP IRP_MJ_*",
                table.label()
            )));
        }
        let pointer = parse_required_hex(address, "dispatch pointer")?;
        let slot = parse_required_hex(address_reference, "dispatch slot")?;
        let response = send_kernel_control(
            if enabled {
                opensysview_proto::kernel_control_action::ENABLE_DISPATCH
            } else {
                opensysview_proto::kernel_control_action::DISABLE_DISPATCH
            },
            0,
            slot,
            if enabled { 0 } else { pointer },
        )?;
        require_control_detail(&response, if enabled {
                "dispatch entry was not tracked as disabled".into()
            } else {
                "dispatch entry was already disabled".into()
            })?;
        Ok(())
    }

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
    ) -> Result<Vec<(String, String)>, KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NDIS,
        )?;
        let kind = ndis_block_kind_from_label(block_type)
            .ok_or_else(|| KernelError::Protocol("unknown NDIS block type".into()))?;
        let address = crate::domain::common::parse_hex_u64(block_address.trim())
            .filter(|value| *value != 0)
            .ok_or_else(|| KernelError::Protocol("invalid NDIS block address".into()))?;
        let driver_fields =
            crate::windows::kernel::flt_client::query_ndis_properties(kind, address)?;
        Ok(build_ndis_properties(
            block_type,
            block_address,
            next_block,
            related_block_object,
            driver_path,
            status,
            interface_index,
            name,
            driver_fields,
            cached_file_version_info,
        ))
    }

    fn set_ndis_filter_bypassed(
        &self,
        block_type: &str,
        block_address: &str,
        driver_path: &str,
        bypassed: bool,
    ) -> Result<(), KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NDIS,
        )?;
        if block_type.trim() != "LWF Filter Block" {
            return Err(KernelError::Protocol(
                "NDIS filter bypass only supports LWF Filter Block".into(),
            ));
        }
        let address = crate::domain::common::parse_hex_u64(block_address.trim())
            .filter(|value| *value != 0)
            .ok_or_else(|| KernelError::Protocol("invalid NDIS block address".into()))?;
        let _ = driver_path;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::SET_NDIS_FILTER_BYPASS,
            u32::from(bypassed),
            address,
            0,
        )?;
        require_control_detail(&response, if bypassed {
                "NDIS filter is already bypassed".into()
            } else {
                "NDIS filter is not bypassed".into()
            })?;
        Ok(())
    }

    fn delete_wfp_callout(
        &self,
        callout_id: &str,
        callout_object: &str,
        _driver_path: &str,
    ) -> Result<(), KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NETIO,
        )?;
        let id = callout_id
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|value| *value != 0)
            .ok_or_else(|| KernelError::Protocol("invalid WFP callout id".into()))?;
        let entry = parse_required_hex(callout_object, "WFP callout object")?;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::REMOVE_WFP_CALLOUT,
            0,
            id as u64,
            entry,
        )?;
        require_control_detail(&response, 
                "driver reported no WFP callout removed".into(),
            )?;
        Ok(())
    }

    fn set_defender_block_rules(&self, enabled: bool) -> Result<(), KernelError> {
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::SET_DEFENDER_BLOCK_RULES,
            0,
            u64::from(enabled),
            0,
        )?;
        require_control_detail(&response, 
                "driver did not update Defender block rules".into(),
            )?;
        Ok(())
    }

    fn query_object_type_methods(
        &self,
        object_type: &str,
    ) -> Result<opensysview_proto::ObjectTypeMethodsResponse, KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NTOSKRNL,
        )?;
        crate::windows::kernel::flt_client::query_object_type_methods(object_type)
    }

    fn set_object_callback_enabled(&self, entry: &str, enabled: bool) -> Result<(), KernelError> {
        let entry = parse_required_hex(entry, "object callback entry")?;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::SET_OBJECT_CALLBACK_ENABLED,
            0,
            entry,
            u64::from(enabled),
        )?;
        require_control_detail(&response, 
                "driver reported no object callback updated".into(),
            )?;
        Ok(())
    }

    fn remove_object_callback(&self, handle: &str, entry: &str) -> Result<(), KernelError> {
        let handle = parse_required_hex(handle, "object callback registration")?;
        let entry = parse_required_hex(entry, "object callback entry")?;
        let response = send_kernel_control(
            opensysview_proto::kernel_control_action::REMOVE_OBJECT_CALLBACK,
            0,
            handle,
            entry,
        )?;
        require_control_detail(&response, 
                "driver reported no object callback removed".into(),
            )?;
        Ok(())
    }

    fn get_thread_details(
        &self,
        pid: u32,
        tid: u32,
    ) -> Result<opensysview_proto::ThreadDetailsResponse, KernelError> {
        crate::windows::kernel::offsets::ensure_module_offsets(
            opensysview_proto::offset_module::NTOSKRNL,
        )?;
        crate::windows::kernel::flt_client::query_thread_details(pid, tid)
    }

    fn force_delete_file(&self, path: &str) -> Result<(), KernelError> {
        crate::windows::kernel::flt_client::force_delete_file(path)
    }

    fn enable_file_monitoring(
        &self,
    ) -> Result<opensysview_proto::EnableFileMonitoringResponse, KernelError> {
        crate::windows::kernel::flt_client::enable_file_monitoring()
    }

    fn send_protocol(&self, opcode_value: u32, payload: &[u8]) -> Result<Vec<u8>, KernelError> {
        crate::windows::kernel::flt_client::send(opcode_value, payload)
    }

    fn query_offset_manifest(
        &self,
    ) -> Result<
        (
            opensysview_proto::OffsetManifestHeader,
            Vec<opensysview_proto::OffsetSlotDescriptor>,
        ),
        KernelError,
    > {
        crate::windows::kernel::flt_client::query_offset_manifest()
    }

    fn query_offset_context(
        &self,
        module_mask: u32,
    ) -> Result<
        (
            opensysview_proto::OffsetContextHeader,
            Vec<opensysview_proto::OffsetModuleContext>,
        ),
        KernelError,
    > {
        crate::windows::kernel::flt_client::query_offset_context(module_mask)
    }

    fn bind_module_offsets(
        &self,
        module_id: u32,
        schema_version: u32,
        fingerprint: &opensysview_proto::ModuleFingerprint,
        entries: &[opensysview_proto::BindOffsetEntry],
    ) -> Result<opensysview_proto::BindModuleOffsetsResponse, KernelError> {
        crate::windows::kernel::flt_client::bind_module_offsets(
            module_id,
            schema_version,
            fingerprint,
            entries,
        )
    }

    fn query_process_summary(
        &self,
        pid: u32,
    ) -> Result<opensysview_proto::ProcessSummaryResponse, KernelError> {
        crate::windows::kernel::flt_client::query_process_summary(pid)
    }

    fn query_process_token(&self, pid: u32) -> Result<Vec<u8>, KernelError> {
        crate::windows::kernel::flt_client::query_process_token(pid)
    }

    fn query_process_token_summary(&self, pid: u32) -> Result<Vec<u8>, KernelError> {
        crate::windows::kernel::flt_client::query_process_token_summary(pid)
    }

    fn query_process_modules(
        &self,
        pid: u32,
    ) -> Result<Vec<opensysview_proto::ProcessModuleEntry>, KernelError> {
        crate::windows::kernel::flt_client::query_process_modules(pid)
    }

    fn query_process_protection(
        &self,
        pid: u32,
    ) -> Result<opensysview_proto::ProcessProtectionResponse, KernelError> {
        crate::windows::kernel::flt_client::query_process_protection(pid)
    }

    fn query_thread_context(
        &self,
        pid: u32,
        tid: u32,
    ) -> Result<opensysview_proto::ThreadContextResponse, KernelError> {
        crate::windows::kernel::flt_client::query_thread_context(pid, tid)
    }

    fn query_thread_unwind(
        &self,
        pid: u32,
        tid: u32,
    ) -> Result<opensysview_proto::ThreadUnwindResponse, KernelError> {
        crate::windows::kernel::flt_client::query_thread_unwind(pid, tid)
    }
}

pub(crate) fn query_object_type_method_rows(
    object_type: &str,
) -> Result<Vec<Vec<String>>, KernelError> {
    crate::windows::kernel::offsets::ensure_module_offsets(
        opensysview_proto::offset_module::NTOSKRNL,
    )?;
    let response = with_driver(|driver| driver.query_object_type_methods(object_type))?;
    if response.method_count as usize != opensysview_proto::MAX_OBJECT_TYPE_METHODS {
        return Err(KernelError::Protocol(
            "object type method count mismatch".into(),
        ));
    }
    let modules = crate::windows::kernel::drivers::driver_modules().unwrap_or_default();
    let method_names = [
        "DumpProcedure",
        "OpenProcedure",
        "CloseProcedure",
        "DeleteProcedure",
        "ParseProcedure",
        "SecurityProcedure",
        "QueryNameProcedure",
        "OkayToCloseProcedure",
    ];
    let mut rows = Vec::with_capacity(response.addresses.len());
    for (index, address) in response.addresses.iter().enumerate() {
        let module = modules.iter().find(|module| {
            let base = module.base;
            let end = base.saturating_add(module.size as u64);
            *address >= base && *address < end
        });
        let path = module
            .map(|module| module_dos_path(&module.path))
            .filter(|path| !path.is_empty())
            .unwrap_or_else(|| "-".to_owned());
        rows.push(vec![
            method_names
                .get(index)
                .copied()
                .unwrap_or("UnknownProcedure")
                .to_owned(),
            if *address == 0 {
                "-".to_owned()
            } else {
                format!("0x{address:016X}")
            },
            path,
            module
                .map(|module| module.company.trim())
                .filter(|value| !value.is_empty())
                .unwrap_or("-")
                .to_owned(),
            module
                .map(|module| module.description.trim())
                .filter(|value| !value.is_empty())
                .unwrap_or("-")
                .to_owned(),
        ]);
    }
    Ok(rows)
}

mod lifecycle;
mod presentation;
mod protocol;

pub use lifecycle::DriverConnectionState;
pub(crate) use lifecycle::{
    connect, connection_state, is_connected, monitor_connection,
};
pub(crate) use presentation::{
    SYSTEM_HANDLES_TABLE_LIMIT, query_system_handles_rows, thread_ethread_rows,
};
use lifecycle::DRIVER_LIFECYCLE;
#[cfg(test)]
use lifecycle::DriverLifecycle;
use presentation::*;
use protocol::*;

pub(crate) fn driver_available() -> bool {
    true
}

/// Driver hello metadata exposed through the lifecycle gate rather than raw transport state.
pub(crate) fn hello_info() -> Option<opensysview_proto::HelloResponse> {
    is_connected()
        .then(crate::windows::kernel::flt_client::hello_info)
        .flatten()
}

pub(crate) fn physical_memory_supported_for_capabilities(capabilities: Option<u32>) -> bool {
    let required = opensysview_proto::capability::PHYSICAL_READ;
    capabilities.is_some_and(|bits| bits & required == required)
}

pub(crate) fn physical_memory_supported() -> bool {
    physical_memory_supported_for_capabilities(hello_info().map(|hello| hello.capabilities))
}

pub(crate) fn physical_memory_write_supported_for_capabilities(
    capabilities: Option<u32>,
) -> bool {
    let required = opensysview_proto::capability::PHYSICAL_READ
        | opensysview_proto::capability::PHYSICAL_WRITE;
    capabilities.is_some_and(|bits| bits & required == required)
}

pub(crate) fn physical_memory_write_supported() -> bool {
    physical_memory_write_supported_for_capabilities(
        hello_info().map(|hello| hello.capabilities),
    )
}

/// 当前后端实现的唯一工厂。
fn backend() -> FltDriverControl {
    FltDriverControl
}

thread_local! {
    static DRIVER_REQUEST_DEPTH: std::cell::Cell<u32> = std::cell::Cell::new(0);
}

struct DriverRequestScope;

impl DriverRequestScope {
    fn enter() -> Self {
        DRIVER_REQUEST_DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
        Self
    }
}

impl Drop for DriverRequestScope {
    fn drop(&mut self) {
        DRIVER_REQUEST_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

fn invoke_driver<R>(
    f: impl FnOnce(&dyn DriverControl) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    if DRIVER_REQUEST_DEPTH.with(|depth| depth.get()) > 0 {
        return f(&backend());
    }
    let _guard = DRIVER_LIFECYCLE.begin_request(true)?;
    let _scope = DriverRequestScope::enter();
    let result = f(&backend());
    if let Err(error) = &result {
        if error.is_connection_lost() {
            DRIVER_LIFECYCLE.mark_disconnected();
        }
    }
    result
}

/// 内核控制操作统一入口：要求驱动已连接，并参与关闭检查与在途计数；
/// 所有 UI/MCP/服务调用都应经过这里。
pub(crate) fn with_driver<R>(
    f: impl FnOnce(&dyn DriverControl) -> Result<R, KernelError>,
) -> Result<R, KernelError> {
    invoke_driver(f)
}

/// 等待所有在途 IOCTL 完成并关闭用户态端口连接，随后由上层卸载驱动或执行卸载脚本。
pub(crate) fn disconnect_and_unload() -> Result<(), KernelError> {
    DRIVER_LIFECYCLE.disconnect_with(crate::windows::kernel::flt_client::disconnect);
    crate::windows::kernel::offsets::clear_bound_offsets();
    Ok(())
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    fn connected_lifecycle() -> DriverLifecycle {
        let lifecycle = DriverLifecycle::new();
        lifecycle
            .connect_with(|| Ok(()), || {}, || {})
            .expect("connect");
        lifecycle
    }

    fn sample_version() -> VersionInfo {
        VersionInfo {
            company: "Example Corporation".into(),
            description: "Example Filter Driver".into(),
            ..Default::default()
        }
    }

    #[test]
    fn callback_and_timer_target_parsers_validate_structured_fields() {
        let process = KernelCallbackTarget {
            kind: NotifyCallbackKind::Process,
            entry: "0xFFFF800012345678",
            cookie: None,
        };
        assert_eq!(
            callback_control_fields(&process).unwrap(),
            (
                opensysview_proto::kernel_control_kind::PROCESS_NOTIFY,
                0xFFFF800012345678,
                0
            )
        );
        let registry = KernelCallbackTarget {
            kind: NotifyCallbackKind::Registry,
            entry: "",
            cookie: Some(0xABC),
        };
        assert_eq!(
            callback_control_fields(&registry).unwrap(),
            (
                opensysview_proto::kernel_control_kind::REGISTRY_NOTIFY,
                0,
                0xABC
            )
        );
        let empty_process = KernelCallbackTarget {
            kind: NotifyCallbackKind::Process,
            entry: "0x0",
            cookie: None,
        };
        assert!(callback_control_fields(&empty_process).is_err());
        let missing_cookie = KernelCallbackTarget {
            kind: NotifyCallbackKind::Registry,
            entry: "0x1",
            cookie: None,
        };
        assert!(callback_control_fields(&missing_cookie).is_err());
        assert!(NotifyCallbackKind::from_label("Unknown").is_err());
        assert_eq!(
            NotifyCallbackKind::from_label("ProcessNotify").unwrap(),
            NotifyCallbackKind::Process
        );
        assert!(DebugCallbackKind::from_label("Unknown").is_err());
        assert_eq!(
            NotifyFilterKind::from_label("FSFilterCb").unwrap(),
            NotifyFilterKind::Legacy
        );
        assert_eq!(
            NotifyFilterKind::from_label("Minifilter").unwrap(),
            NotifyFilterKind::MiniFilter
        );
        assert!(NotifyFilterKind::from_label("Unknown").is_err());
        assert_eq!(
            KernelTimerKind::from_label("IoTimeR").unwrap(),
            KernelTimerKind::IoTimer
        );
        assert!(KernelTimerKind::from_label("Unknown").is_err());
        assert_eq!(parse_optional_hex("-").unwrap(), None);
        assert_eq!(parse_optional_hex("0x1234").unwrap(), Some(0x1234));
        assert!(parse_optional_hex("bad").is_err());
    }

    #[test]
    fn physical_memory_capabilities_separate_read_and_write() {
        use opensysview_proto::capability;
        assert!(!physical_memory_supported_for_capabilities(None));
        assert!(!physical_memory_supported_for_capabilities(Some(0)));
        assert!(!physical_memory_supported_for_capabilities(Some(
            capability::MEMORY_READ
        )));
        assert!(physical_memory_supported_for_capabilities(Some(
            capability::PHYSICAL_READ
        )));
        assert!(physical_memory_supported_for_capabilities(Some(
            capability::PHYSICAL_READ | capability::PHYSICAL_WRITE
        )));
        assert!(!physical_memory_write_supported_for_capabilities(None));
        assert!(!physical_memory_write_supported_for_capabilities(Some(
            capability::PHYSICAL_READ
        )));
        assert!(!physical_memory_write_supported_for_capabilities(Some(
            capability::PHYSICAL_WRITE
        )));
        assert!(physical_memory_write_supported_for_capabilities(Some(
            capability::PHYSICAL_READ | capability::PHYSICAL_WRITE
        )));
    }

    #[test]
    fn minifilter_row_enrichment_fills_module_path_company_and_description() {
        let mut rows = vec![vec![
            "ExampleFilter".into(),
            "-".into(),
            r"\SystemRoot\System32\drivers\ExampleFilter.sys".into(),
            "-".into(),
            "instances=2".into(),
            "0xFFFFF80000001000".into(),
            "400000".into(),
        ]];
        enrich_table_rows_with(&mut rows, 2, 3, 4, |path| {
            assert!(
                path.to_ascii_lowercase()
                    .ends_with(r"\system32\drivers\examplefilter.sys")
            );
            sample_version()
        });
        assert!(!rows[0][2].starts_with(r"\SystemRoot\"));
        assert_eq!(rows[0][3], "Example Corporation");
        assert_eq!(rows[0][4], "instances=2; Example Filter Driver");
    }

    #[test]
    fn ssdt_tables_map_to_protocol_ids_and_symbol_columns() {
        use crate::services::background::KernelSymbolTable;
        use opensysview_proto::table_id;
        assert_eq!(kernel_table_id(KernelTable::Ssdt), Some(table_id::SSDT));
        assert_eq!(
            kernel_table_id(KernelTable::ShadowSsdt),
            Some(table_id::SHADOW_SSDT)
        );
        for table in [KernelTable::Ssdt, KernelTable::ShadowSsdt] {
            assert_eq!(
                kernel_table_offset_modules(table),
                &[opensysview_proto::offset_module::NTOSKRNL]
            );
        }
        for (table, key) in [
            (KernelSymbolTable::Ssdt, "ssdt"),
            (KernelSymbolTable::ShadowSsdt, "shadowSsdt"),
        ] {
            assert_eq!(table.table_key(), key);
            assert_eq!(table.symbol_column(), 2);
            assert_eq!(table.address_column(), 3);
            assert_eq!(table.path_column(), 4);
        }
    }

    #[test]
    fn hotkeys_map_to_protocol_id_and_enrich_process_and_window_columns() {
        assert_eq!(
            kernel_table_id(KernelTable::Hotkeys),
            Some(opensysview_proto::table_id::HOTKEYS)
        );
        let mut rows = vec![vec![
            "explorer.exe".into(),
            "1234".into(),
            "5678".into(),
            "Ctrl+Alt+H".into(),
            r"\SystemRoot\System32\explorer.exe".into(),
            "-".into(),
            "0xFFFFF80000001000".into(),
            "42".into(),
            "0x1A2B".into(),
            "-".into(),
            "-".into(),
        ]];
        enrich_hotkey_rows_with(
            &mut rows,
            |path| {
                assert!(
                    path.to_ascii_lowercase()
                        .ends_with(r"\system32\explorer.exe")
                );
                VersionInfo {
                    description: "Windows Explorer".into(),
                    ..Default::default()
                }
            },
            |hwnd| {
                assert_eq!(hwnd, 0x1A2B);
                ("Example Window".into(), "CabinetWClass".into())
            },
        );
        assert!(rows[0][4].to_ascii_lowercase().ends_with(r"\system32\explorer.exe"));
        assert_eq!(rows[0][5], "Windows Explorer");
        assert_eq!(rows[0][8], "0x1A2B");
        assert_eq!(rows[0][9], "Example Window");
        assert_eq!(rows[0][10], "CabinetWClass");
    }

    #[test]
    fn hotkeys_keep_existing_values_and_ignore_missing_handle() {
        let mut rows = vec![vec![
            "app.exe".into(),
            "10".into(),
            "20".into(),
            "F5".into(),
            "-".into(),
            "Existing Desc".into(),
            "0xFFFFF80000002000".into(),
            "7".into(),
            "-".into(),
            "Existing Title".into(),
            "Existing Class".into(),
        ]];
        enrich_hotkey_rows_with(
            &mut rows,
            |_| panic!("missing path should not be looked up"),
            |_| panic!("missing handle should not be queried"),
        );
        assert_eq!(rows[0][4], "-");
        assert_eq!(rows[0][5], "Existing Desc");
        assert_eq!(rows[0][9], "Existing Title");
        assert_eq!(rows[0][10], "Existing Class");
    }

    #[test]
    fn gui_tables_map_to_protocol_ids_and_enrich_rows() {
        use opensysview_proto::table_id;
        assert_eq!(
            kernel_table_id(KernelTable::GuiMessageHooks),
            Some(table_id::GUI_MESSAGE_HOOKS)
        );
        assert_eq!(
            kernel_table_id(KernelTable::GuiEventHooks),
            Some(table_id::GUI_EVENT_HOOKS)
        );
        assert_eq!(
            kernel_table_id(KernelTable::GuiWindowTimers),
            Some(table_id::GUI_WINDOW_TIMERS)
        );

        let module_lookup = |pid: u32, address: u64| {
            assert_eq!(pid, 4321);
            assert_eq!(address, 0x7FF0_0000_1234);
            r"\SystemRoot\System32\hook.dll".to_owned()
        };
        let mut message_rows = vec![vec![
            "0x1A2B".into(),
            "WH_GETMESSAGE".into(),
            "0x41".into(),
            "0x00007FF000001234".into(),
            "-".into(),
            "4321".into(),
            "0".into(),
            "-".into(),
        ]];
        enrich_gui_rows_with(
            &mut message_rows,
            GuiEnrichLayout {
                module_col: 4,
                function_col: 3,
                pid_col: 5,
                process_col: Some(7),
                path_col: None,
            },
            &[],
            |pid| {
                assert_eq!(pid, 4321);
                ("explorer.exe".into(), "C:\\Windows\\explorer.exe".into())
            },
            module_lookup,
        );
        assert!(message_rows[0][4].to_ascii_lowercase().ends_with(r"\system32\hook.dll"));
        assert_eq!(message_rows[0][7], "explorer.exe");

        let mut event_rows = vec![vec![
            "0x2B".into(),
            "0x3".into(),
            "0x4".into(),
            "0x2".into(),
            "0x00007FF000001234".into(),
            "-".into(),
            "4321".into(),
            "0".into(),
            "-".into(),
        ]];
        enrich_gui_rows_with(
            &mut event_rows,
            GuiEnrichLayout {
                module_col: 5,
                function_col: 4,
                pid_col: 6,
                process_col: Some(8),
                path_col: None,
            },
            &[],
            |_| ("explorer.exe".into(), "C:\\Windows\\explorer.exe".into()),
            module_lookup,
        );
        assert!(event_rows[0][5].to_ascii_lowercase().ends_with(r"\system32\hook.dll"));
        assert_eq!(event_rows[0][8], "explorer.exe");

        let mut timer_rows = vec![vec![
            "0xFFFFF80000001000".into(),
            "100".into(),
            "0x8".into(),
            "0x00007FF000001234".into(),
            "-".into(),
            "4321".into(),
            "88".into(),
            r"\Device\HarddiskVolume3\Windows\explorer.exe".into(),
        ]];
        enrich_gui_rows_with(
            &mut timer_rows,
            GuiEnrichLayout {
                module_col: 4,
                function_col: 3,
                pid_col: 5,
                process_col: None,
                path_col: Some(7),
            },
            &[(
                r"\Device\HarddiskVolume3".to_owned(),
                "C:".to_owned(),
            )],
            |_| ("explorer.exe".into(), "C:\\Windows\\explorer.exe".into()),
            module_lookup,
        );
        assert!(timer_rows[0][4].to_ascii_lowercase().ends_with(r"\system32\hook.dll"));
        assert_eq!(timer_rows[0][7], r"C:\Windows\explorer.exe");
    }

    #[test]
    fn notify_filters_maps_to_protocol_id_and_normalizes_driver_path() {
        use opensysview_proto::table_id;
        assert_eq!(
            kernel_table_id(KernelTable::NotifyFilters),
            Some(table_id::NOTIFY_FILTERS)
        );
        let mut rows = vec![vec![
            r"\FileSystem\ExampleFilter".into(),
            "FSFilter".into(),
            r"\SystemRoot\System32\drivers\example.sys".into(),
            "0xFFFFF80000001000".into(),
            r"\Device\ExampleFilter0".into(),
            "0xFFFFF80000002000".into(),
            r"\FileSystem\Ntfs".into(),
            "0xFFFFF80000003000".into(),
        ]];
        normalize_module_path_column(&mut rows, 2);
        assert!(rows[0][2].to_ascii_lowercase().ends_with(r"\system32\drivers\example.sys"));
        assert!(!rows[0][2].to_ascii_lowercase().starts_with(r"\systemroot"));
        assert_eq!(rows[0][6], r"\FileSystem\Ntfs");
        assert_eq!(rows[0][7], "0xFFFFF80000003000");
    }

    #[test]
    fn gui_handles_maps_to_protocol_id_and_enriches_process_name() {
        use opensysview_proto::table_id;
        assert_eq!(
            kernel_table_id(KernelTable::GuiHandles),
            Some(table_id::GUI_HANDLES)
        );
        let mut rows = vec![
            vec![
                "0x120001A".into(),
                "Uswd".into(),
                "0x0".into(),
                "0xFFFFF80000001000".into(),
                "4321".into(),
                "88".into(),
                "-".into(),
            ],
            vec![
                "0x220001B".into(),
                "Umen".into(),
                "0x2".into(),
                "0xFFFFF80000002000".into(),
                "-".into(),
                "-".into(),
                "-".into(),
            ],
        ];
        enrich_gui_handle_rows_with(&mut rows, |pid| {
            assert_eq!(pid, 4321);
            "explorer.exe".to_owned()
        });
        assert_eq!(rows[0][6], "explorer.exe");
        assert_eq!(rows[1][6], "-");
    }

    #[test]
    fn notify_timers_maps_to_protocol_id_and_enriches_module_columns() {
        assert_eq!(
            kernel_table_id(KernelTable::NotifyTimers),
            Some(opensysview_proto::table_id::NOTIFY_TIMERS)
        );
        let mut rows = vec![vec![
            "0xFFFFF80000001234".into(),
            "Notification".into(),
            "100".into(),
            "Active".into(),
            r"\SystemRoot\System32\drivers\Example.sys".into(),
            "0xFFFFF80000005678".into(),
            "0xFFFFF80000009ABC".into(),
            "Existing Corp".into(),
            "Existing Desc".into(),
            "-".into(),
        ]];
        enrich_module_table_rows(KernelTable::NotifyTimers, &mut rows);
        assert!(
            rows[0][4]
                .to_ascii_lowercase()
                .ends_with(r"\system32\drivers\example.sys")
        );
        assert_eq!(rows[0][7], "Existing Corp");
        assert_eq!(rows[0][8], "Existing Desc");
    }

    #[test]
    fn notify_workers_maps_to_protocol_id_and_enriches_columns() {
        assert_eq!(
            kernel_table_id(KernelTable::NotifyWorkers),
            Some(opensysview_proto::table_id::NOTIFY_WORKERS)
        );
        let mut rows = vec![vec![
            "0xFFFFF80000001000".into(),
            "88".into(),
            "8".into(),
            "1234".into(),
            "Waiting (wait 6)".into(),
            "0xFFFFF80000002000".into(),
            r"\SystemRoot\System32\ntoskrnl.exe".into(),
            "Existing Corp".into(),
            "Existing Desc".into(),
            "-".into(),
        ]];
        enrich_module_table_rows(KernelTable::NotifyWorkers, &mut rows);
        assert!(
            rows[0][6]
                .to_ascii_lowercase()
                .ends_with(r"\system32\ntoskrnl.exe")
        );
        assert_eq!(rows[0][7], "Existing Corp");
        assert_eq!(rows[0][8], "Existing Desc");
    }

    #[test]
    fn debug_callback_tables_map_to_protocol_ids_and_enrich_columns() {
        use opensysview_proto::table_id;
        assert_eq!(
            kernel_table_id(KernelTable::DebugCallbacks),
            Some(table_id::DEBUG_CALLBACKS)
        );
        assert_eq!(
            kernel_table_id(KernelTable::DebugExceptions),
            Some(table_id::DEBUG_EXCEPTIONS)
        );
        let mut rows = vec![vec![
            "0xFFFFF80000001000".into(),
            "KbCallbackDumpIo".into(),
            r"\SystemRoot\System32\drivers\Example.sys".into(),
            "ExampleComponent".into(),
            "Existing Corp".into(),
            "Existing Desc".into(),
        ]];
        enrich_module_table_rows(KernelTable::DebugCallbacks, &mut rows);
        assert!(
            rows[0][2]
                .to_ascii_lowercase()
                .ends_with(r"\system32\drivers\example.sys")
        );
        assert_eq!(rows[0][4], "Existing Corp");
        assert_eq!(rows[0][5], "Existing Desc");
    }

    #[test]
    fn ndis_table_maps_to_protocol_id_and_normalizes_driver_paths() {
        assert_eq!(
            kernel_table_id(KernelTable::Ndis),
            Some(opensysview_proto::table_id::NDIS)
        );
        let mut rows = vec![vec![
            "LWF Filter Block".into(),
            "0xFFFFF80000001000".into(),
            "-".into(),
            "0xFFFFF80000002000".into(),
            r"\SystemRoot\System32\drivers\Example.sys".into(),
            "4 (0x4)".into(),
            "21".into(),
            "Example Filter".into(),
            "-".into(),
        ]];
        enrich_module_table_rows(KernelTable::Ndis, &mut rows);
        assert!(
            rows[0][4]
                .to_ascii_lowercase()
                .ends_with(r"\system32\drivers\example.sys")
        );
        assert_eq!(rows[0][5], "4 (0x4)");
        assert_eq!(rows[0][6], "21");
        assert_eq!(rows[0][7], "Example Filter");
    }

    #[test]
    fn ndis_properties_merge_driver_fields_and_version_info() {
        assert_eq!(
            ndis_block_kind_from_label("LWF Filter Block"),
            Some(opensysview_proto::ndis_block_kind::FILTER)
        );
        assert_eq!(
            ndis_block_kind_from_label("Miniport Block"),
            Some(opensysview_proto::ndis_block_kind::MINIPORT)
        );
        assert_eq!(
            ndis_block_kind_from_label("Protocol Block"),
            Some(opensysview_proto::ndis_block_kind::PROTOCOL)
        );
        assert_eq!(ndis_block_kind_from_label("unknown"), None);
        let fields = build_ndis_properties(
            "Miniport Block",
            "0xFFFFF80000001000",
            "-",
            "0xFFFFF80000002000",
            r"\SystemRoot\System32\drivers\Example.sys",
            "4 (0x4)",
            "21",
            "Example Adapter",
            vec![
                ("名称".into(), "MiniportName".into()),
                ("上下文".into(), "0xFFFFF80000003000".into()),
            ],
            |path| {
                assert!(
                    path.to_ascii_lowercase()
                        .ends_with(r"\system32\drivers\example.sys")
                );
                VersionInfo {
                    company: "Example Corp".into(),
                    description: "Example Driver".into(),
                    ..Default::default()
                }
            },
        );
        let value = |key: &str| {
            fields
                .iter()
                .find(|(existing, _)| existing == key)
                .map(|(_, value)| value.as_str())
                .unwrap_or_else(|| panic!("missing NDIS property {key}"))
        };
        assert!(value("驱动路径").to_ascii_lowercase().ends_with(r"\system32\drivers\example.sys"));
        assert_eq!(value("名称"), "MiniportName");
        assert_eq!(value("上下文"), "0xFFFFF80000003000");
        assert_eq!(value("状态"), "4 (0x4)");
        assert_eq!(value("公司"), "Example Corp");
        assert_eq!(value("描述"), "Example Driver");
    }

    #[test]
    fn minifilter_operations_map_to_protocol_id_and_module_columns() {
        assert_eq!(
            kernel_table_id(KernelTable::MinifilterOperations),
            Some(opensysview_proto::table_id::MINIFILTER_OPERATIONS)
        );
        assert_eq!(KernelTable::MinifilterOperations.table_key(), "minifilterOps");
        let mut rows = vec![vec![
            "ExampleFilter".into(),
            "IRP_MJ_CREATE".into(),
            "0xFFFFF80000001000".into(),
            "-".into(),
            r"\SystemRoot\System32\drivers\Example.sys".into(),
            "-".into(),
            "-".into(),
            "0xFFFFF80000002000".into(),
        ]];
        enrich_module_table_rows(KernelTable::MinifilterOperations, &mut rows);
        assert!(
            rows[0][4]
                .to_ascii_lowercase()
                .ends_with(r"\system32\drivers\example.sys")
        );
        assert_eq!(rows[0][1], "IRP_MJ_CREATE");
        assert_eq!(rows[0][7], "0xFFFFF80000002000");
    }

    #[test]
    fn system_handle_rows_map_type_process_and_addresses() {
        assert_eq!(
            kernel_table_id(KernelTable::SystemHandles),
            Some(opensysview_proto::table_id::SYSTEM_HANDLES)
        );
        let entry = opensysview_proto::SystemHandlesEntry {
            pid: 4321,
            type_index: 18,
            reserved0: 0,
            handle: 0x4C,
            access: 0x001F_0003,
            attributes: 0x40,
            object: 0xFFFF_8000_1234_5678,
        };
        let rows = format_system_handle_rows(
            &[entry],
            &HashMap::from([(4321u32, "example.exe".to_owned())]),
            &HashMap::from([(18u16, "File".to_owned())]),
        );
        assert_eq!(
            rows,
            vec![vec![
                "4321".to_owned(),
                "example.exe".to_owned(),
                "0x4C".to_owned(),
                "File".to_owned(),
                "0x1F0003".to_owned(),
                "0x40".to_owned(),
                "0xFFFF800012345678".to_owned(),
            ]]
        );
        let fallback = format_system_handle_rows(&[entry], &HashMap::new(), &HashMap::new());
        assert_eq!(fallback[0][1], "-");
        assert_eq!(fallback[0][3], "Type #18");
    }

    #[test]
    fn thread_ethread_rows_include_extended_offset_fields() {
        let details = opensysview_proto::ThreadDetailsResponse {
            tid: 77,
            pid: 42,
            irp_list_count: 3,
            detail_flags: opensysview_proto::thread_flags::IRP_LIST
                | opensysview_proto::thread_flags::IRP_LIST_TRUNCATED
                | opensysview_proto::thread_flags::TOP_LEVEL_IRP
                | opensysview_proto::thread_flags::IMPERSONATION_DATA
                | opensysview_proto::thread_flags::EXTENDED_FIELDS,
            top_level_irp: 0xFFFF_8000_1234_5678,
            impersonation_data: 0xFFFF_8000_8765_4321,
            stack_base: 0xFFFF_9000_0001_0000,
            stack_limit: 0xFFFF_9000_0000_F000,
            kernel_stack: 0xFFFF_9000_0001_0000,
            wait_time: 5,
            previous_mode: 1,
            same_thread_apc_flags: 0xA5,
            thread_name_len: 6,
            thread_name: {
                let mut name = [0u16; 32];
                for (index, unit) in "Worker".encode_utf16().enumerate() {
                    name[index] = unit;
                }
                name
            },
            ..Default::default()
        };
        let mut details = details;
        details.irp_list_entries = 2;
        details.irp_list[0] = 0xFFFF_8000_1111_1111;
        details.irp_list[1] = 0xFFFF_8000_2222_2222;
        let rows = thread_ethread_rows(&details);
        let row = |name: &str| {
            rows.iter()
                .find(|row| row.get(1).map(String::as_str) == Some(name))
                .unwrap_or_else(|| panic!("missing row {name}"))
        };
        let irp = row("IrpListCount");
        assert_eq!(irp[2], "3");
        assert_eq!(irp[3], "truncated");
        assert_eq!(row("TopLevelIrp")[2], "0xFFFF800012345678");
        assert_eq!(
            row("ClientSecurity.ImpersonationData")[2],
            "0xFFFF800087654321"
        );
        assert_eq!(
            row("ClientSecurity.ImpersonationToken")[2],
            "0xFFFF800087654320"
        );
        assert_eq!(row("ClientSecurity.ImpersonationLevel")[2], "Identification (1)");
        assert_eq!(row("ClientSecurity.EffectiveOnly")[2], "false");
        assert_eq!(row("IrpList[0]")[2], "0xFFFF800011111111");
        assert_eq!(row("IrpList[1]")[2], "0xFFFF800022222222");
        assert_eq!(row("Tcb.StackBase")[2], "0xFFFF900000010000");
        assert_eq!(row("Tcb.WaitTime")[2], "5");
        assert_eq!(row("SameThreadApcFlags")[2], "0x000000A5");
        assert_eq!(row("ThreadName")[2], "Worker");

        let unavailable = thread_ethread_rows(&opensysview_proto::ThreadDetailsResponse::default());
        let missing = unavailable
            .iter()
            .find(|row| row.get(1).map(String::as_str) == Some("IrpListCount"))
            .expect("IrpListCount row");
        assert_eq!(missing[2], "-");
        let missing_top = unavailable
            .iter()
            .find(|row| row.get(1).map(String::as_str) == Some("TopLevelIrp"))
            .expect("TopLevelIrp row");
        assert_eq!(missing_top[2], "-");
        assert_eq!(
            row("ClientSecurity.ImpersonationToken")[2],
            "0xFFFF800087654320"
        );
        let unavailable_token = unavailable
            .iter()
            .find(|row| {
                row.get(1).map(String::as_str) == Some("ClientSecurity.ImpersonationToken")
            })
            .expect("ImpersonationToken row");
        assert_eq!(unavailable_token[2], "-");
    }

    #[test]
    fn table_enrichment_keeps_existing_company_and_ignores_missing_path() {
        let mut rows = vec![
            vec![
                "row".into(),
                "-".into(),
                r"\SystemRoot\System32\drivers\Example.sys".into(),
                "Existing Corp".into(),
                "-".into(),
            ],
            vec!["missing".into(), "-".into(), "-".into(), "-".into(), "-".into()],
            vec![
                "anomaly".into(),
                "-".into(),
                r"\SystemRoot\System32\drivers\Example.sys".into(),
                "-".into(),
                "! outside module .text".into(),
            ],
        ];
        enrich_table_rows_with(&mut rows, 2, 3, 4, |_| sample_version());
        assert_eq!(rows[0][3], "Existing Corp");
        assert_eq!(rows[0][4], "Example Filter Driver");
        assert_eq!(rows[1][2], "-");
        assert_eq!(rows[1][3], "-");
        assert_eq!(rows[2][4], "! outside module .text; Example Filter Driver");
    }

    #[test]
    fn table_enrichment_deduplicates_path_and_version_lookup_without_changing_rows() {
        let lookups = Cell::new(0usize);
        let mut rows = vec![
            vec![
                "a".into(),
                "-".into(),
                r"\SystemRoot\System32\drivers\Example.sys".into(),
                "-".into(),
                "instances=2".into(),
            ],
            vec![
                "b".into(),
                "-".into(),
                r"\SystemRoot\System32\drivers\Example.sys".into(),
                "-".into(),
                "-".into(),
            ],
            vec![
                "c".into(),
                "-".into(),
                r"\SystemRoot\System32\drivers\Other.sys".into(),
                "-".into(),
                "-".into(),
            ],
        ];
        enrich_table_rows_with(&mut rows, 2, 3, 4, |path| {
            lookups.set(lookups.get() + 1);
            if path.to_ascii_lowercase().ends_with("example.sys") {
                sample_version()
            } else {
                VersionInfo {
                    description: "Other Driver".into(),
                    ..Default::default()
                }
            }
        });
        assert_eq!(lookups.get(), 2);
        assert_eq!(rows[0][2], rows[1][2]);
        assert!(rows[0][2]
            .to_ascii_lowercase()
            .ends_with(r"\system32\drivers\example.sys"));
        assert_eq!(rows[0][4], "instances=2; Example Filter Driver");
        assert_eq!(rows[1][3], "Example Corporation");
        assert_eq!(rows[1][4], "Example Filter Driver");
        assert_eq!(rows[2][4], "Other Driver");
        assert_eq!(rows[2][3], "-");
    }

    #[test]
    fn hotkey_and_gui_enrichment_cache_duplicate_paths_and_process_lookups() {
        let lookups = Cell::new(0usize);
        let process_lookups = Cell::new(0usize);
        let mut hotkey_rows = vec![
            vec![
                "a".into(),
                "1".into(),
                "2".into(),
                "F1".into(),
                r"\SystemRoot\System32\explorer.exe".into(),
                "-".into(),
                "0".into(),
                "0".into(),
                "-".into(),
                "-".into(),
                "-".into(),
            ],
            vec![
                "b".into(),
                "1".into(),
                "2".into(),
                "F2".into(),
                r"\SystemRoot\System32\explorer.exe".into(),
                "-".into(),
                "0".into(),
                "0".into(),
                "-".into(),
                "-".into(),
                "-".into(),
            ],
        ];
        enrich_hotkey_rows_with(
            &mut hotkey_rows,
            |_| {
                lookups.set(lookups.get() + 1);
                VersionInfo {
                    description: "Windows Explorer".into(),
                    ..Default::default()
                }
            },
            |_| (String::new(), String::new()),
        );
        assert_eq!(lookups.get(), 1);
        assert_eq!(hotkey_rows[0][5], "Windows Explorer");
        assert_eq!(hotkey_rows[1][5], "Windows Explorer");
        assert_eq!(hotkey_rows[0][4], hotkey_rows[1][4]);

        let mut gui_rows = vec![
            vec![
                "0x1".into(),
                "0x2".into(),
                "0x3".into(),
                "-".into(),
                "4321".into(),
                "0".into(),
                "-".into(),
                "-".into(),
            ],
            vec![
                "0x4".into(),
                "0x5".into(),
                "0x6".into(),
                "-".into(),
                "4321".into(),
                "0".into(),
                "-".into(),
                "-".into(),
            ],
        ];
        enrich_gui_rows_with(
            &mut gui_rows,
            GuiEnrichLayout {
                module_col: 3,
                function_col: 2,
                pid_col: 4,
                process_col: Some(6),
                path_col: Some(7),
            },
            &[],
            |pid| {
                process_lookups.set(process_lookups.get() + 1);
                assert_eq!(pid, 4321);
                ("explorer.exe".into(), r"C:\Windows\explorer.exe".into())
            },
            |_, _| String::new(),
        );
        assert_eq!(process_lookups.get(), 1);
        assert_eq!(gui_rows[0][6], "explorer.exe");
        assert_eq!(gui_rows[1][6], "explorer.exe");
        assert_eq!(gui_rows[0][7], r"C:\Windows\explorer.exe");
        assert_eq!(gui_rows[1][7], r"C:\Windows\explorer.exe");
    }

    #[test]
    fn lifecycle_connect_tracks_connecting_then_connected() {
        let lifecycle = DriverLifecycle::new();
        assert_eq!(lifecycle.state(), DriverConnectionState::Disconnected);
        let observed = RefCell::new(Vec::new());
        let result = lifecycle.connect_with(
            || {
                observed.borrow_mut().push(lifecycle.state());
                Ok(())
            },
            || {},
            || observed.borrow_mut().push(lifecycle.state()),
        );
        assert!(result.is_ok());
        assert_eq!(
            *observed.borrow(),
            vec![
                DriverConnectionState::Connecting,
                DriverConnectionState::Connected
            ]
        );
        assert!(lifecycle.is_connected());
        assert!(matches!(
            lifecycle.begin_request(true),
            Ok(_)
        ));
    }

    #[test]
    fn lifecycle_connect_is_idempotent_when_connected() {
        let lifecycle = DriverLifecycle::new();
        let connects = Cell::new(0);
        lifecycle
            .connect_with(
                || {
                    connects.set(connects.get() + 1);
                    Ok(())
                },
                || {},
                || {},
            )
            .expect("first connect");
        lifecycle
            .connect_with(
                || {
                    connects.set(connects.get() + 1);
                    Ok(())
                },
                || {},
                || {},
            )
            .expect("second connect");
        assert_eq!(connects.get(), 1);
    }

    #[test]
    fn lifecycle_connect_failure_returns_to_disconnected() {
        let lifecycle = DriverLifecycle::new();
        let result =
            lifecycle.connect_with(|| Err(KernelError::DriverNotConnected), || {}, || {});
        assert!(matches!(result, Err(KernelError::DriverNotConnected)));
        assert_eq!(lifecycle.state(), DriverConnectionState::Disconnected);
        assert!(matches!(
            lifecycle.begin_request(true),
            Err(KernelError::DriverNotConnected)
        ));
    }

    #[test]
    fn lifecycle_version_mismatch_is_distinct_and_retryable() {
        let lifecycle = DriverLifecycle::new();
        let result = lifecycle.connect_with(
            || {
                Err(KernelError::VersionMismatch {
                    app: 1,
                    driver: 2,
                })
            },
            || {},
            || {},
        );
        assert!(matches!(
            result,
            Err(KernelError::VersionMismatch {
                app: 1,
                driver: 2
            })
        ));
        assert_eq!(lifecycle.state(), DriverConnectionState::VersionMismatch);
        let observed_connecting = Cell::new(false);
        lifecycle
            .connect_with(
                || {
                    observed_connecting.set(lifecycle.state() == DriverConnectionState::Connecting);
                    Ok(())
                },
                || {},
                || {},
            )
            .expect("retry");
        assert!(observed_connecting.get());
        assert_eq!(lifecycle.state(), DriverConnectionState::Connected);
    }

    #[test]
    fn lifecycle_inflight_requests_drain_before_closing() {
        let lifecycle = connected_lifecycle();
        let guard = lifecycle.begin_request(true).expect("in-flight request");
        lifecycle.request_disconnect();
        assert_eq!(lifecycle.state(), DriverConnectionState::Draining);
        assert!(matches!(
            lifecycle.begin_request(true),
            Err(KernelError::DriverClosing)
        ));
        drop(guard);
        assert_eq!(lifecycle.state(), DriverConnectionState::Closing);
        let disconnects = Cell::new(0);
        lifecycle.disconnect_with(|| disconnects.set(disconnects.get() + 1));
        assert_eq!(lifecycle.state(), DriverConnectionState::Disconnected);
        assert_eq!(disconnects.get(), 1);
    }

    #[test]
    fn lifecycle_concurrent_inflight_requests_drain_before_closing() {
        let lifecycle = connected_lifecycle();
        let workers = 4usize;
        let acquired = std::sync::Barrier::new(workers + 1);
        let release = std::sync::Barrier::new(workers + 1);
        let lifecycle_ref = &lifecycle;
        let acquired_ref = &acquired;
        let release_ref = &release;
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(move || {
                    let guard = lifecycle_ref
                        .begin_request(true)
                        .expect("concurrent in-flight request");
                    acquired_ref.wait();
                    release_ref.wait();
                    drop(guard);
                });
            }
            acquired.wait();
            lifecycle.request_disconnect();
            assert_eq!(lifecycle.state(), DriverConnectionState::Draining);
            assert!(matches!(
                lifecycle.begin_request(true),
                Err(KernelError::DriverClosing)
            ));
            release.wait();
        });
        assert_eq!(lifecycle.state(), DriverConnectionState::Closing);
        lifecycle.disconnect_with(|| {});
        assert_eq!(lifecycle.state(), DriverConnectionState::Disconnected);
    }

    #[test]
    fn lifecycle_request_disconnect_without_inflight_is_closing() {
        let lifecycle = connected_lifecycle();
        lifecycle.request_disconnect();
        assert_eq!(lifecycle.state(), DriverConnectionState::Closing);
        lifecycle.disconnect_with(|| {});
        assert_eq!(lifecycle.state(), DriverConnectionState::Disconnected);
    }

    #[test]
    fn lifecycle_connect_aborted_by_disconnect_during_connecting() {
        let lifecycle = DriverLifecycle::new();
        let disconnects = Cell::new(0);
        let result = lifecycle.connect_with(
            || {
                lifecycle.request_disconnect();
                Ok(())
            },
            || disconnects.set(disconnects.get() + 1),
            || panic!("must not complete connection after disconnect"),
        );
        assert!(matches!(result, Err(KernelError::DriverClosing)));
        assert_eq!(lifecycle.state(), DriverConnectionState::Closing);
        assert_eq!(disconnects.get(), 1);
    }

    #[test]
    fn lifecycle_monitor_marks_transport_loss_without_implicit_reconnect() {
        let lifecycle = connected_lifecycle();
        let disconnects = Cell::new(0);
        let state = lifecycle.monitor_with(
            || Err(KernelError::DriverNotConnected),
            || disconnects.set(disconnects.get() + 1),
        );
        assert_eq!(state, DriverConnectionState::Disconnected);
        assert_eq!(disconnects.get(), 0);
    }

    #[test]
    fn lifecycle_monitor_handles_driver_shutdown_status() {
        let lifecycle = connected_lifecycle();
        let disconnects = Cell::new(0);
        let state = lifecycle.monitor_with(
            || Ok(opensysview_proto::lifecycle::SHUTTING_DOWN),
            || disconnects.set(disconnects.get() + 1),
        );
        assert_eq!(state, DriverConnectionState::Disconnected);
        assert_eq!(disconnects.get(), 1);
    }

    #[test]
    fn lifecycle_monitor_keeps_connection_on_non_fatal_status_error() {
        let lifecycle = connected_lifecycle();
        let state = lifecycle.monitor_with(
            || Err(KernelError::Timeout),
            || panic!("must not disconnect on non-fatal error"),
        );
        assert_eq!(state, DriverConnectionState::Connected);
    }

    #[test]
    fn lifecycle_monitor_reports_disconnected_and_respects_closing() {
        let lifecycle = DriverLifecycle::new();
        let state = lifecycle.monitor_with(
            || panic!("status must not be queried while disconnected"),
            || panic!("disconnect must not run while disconnected"),
        );
        assert_eq!(state, DriverConnectionState::Disconnected);

        lifecycle.request_disconnect();
        let state = lifecycle.monitor_with(
            || panic!("status must not be queried while closing"),
            || panic!("disconnect must not run while closing"),
        );
        assert_eq!(state, DriverConnectionState::Closing);
    }
}
