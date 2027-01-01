//! 内核/回调/GUI Hook 控制的共享动作适配器，供 App 异步任务与 MCP 工具复用。

use crate::application::error::{AppError, KernelError};
use crate::windows::kernel::driver_control::{KernelTable, NotifyAction, with_driver};

/// 统一的分页系统句柄查询入口；`pid == 0` 表示全局句柄表。
pub(crate) fn system_handles_rows(
    pid: u32,
    offset: u32,
    limit: usize,
) -> Result<(u32, Vec<Vec<String>>), AppError> {
    crate::windows::kernel::driver_control::query_system_handles_rows(pid, offset, limit)
        .map_err(AppError::from)
}

/// UI 与 MCP 共用同一张表的取数路径：WFP Filters/SPI 统一走用户态实现，其余走驱动。
pub(crate) fn kernel_table_rows(table: KernelTable) -> Result<Vec<Vec<String>>, AppError> {
    crate::windows::kernel::table_rows::kernel_table_rows(table).map_err(AppError::from)
}

/// 从完整 Minifilter 操作回调表中筛选指定微过滤器的行：
/// 优先按 `FLT_FILTER` 对象地址匹配，对象地址缺失或未命中时回退到过滤器名称。
pub(crate) fn filter_minifilter_operation_rows(
    rows: Vec<Vec<String>>,
    filter_name: &str,
    filter_object: &str,
) -> Vec<Vec<String>> {
    use crate::domain::kernel_columns::minifilter_operations;
    let object = filter_object.trim();
    if !object.is_empty() && object != "-" {
        let matched: Vec<Vec<String>> = rows
            .iter()
            .filter(|row| {
                row.get(minifilter_operations::FILTER_OBJECT)
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case(object))
            })
            .cloned()
            .collect();
        if !matched.is_empty() {
            return matched;
        }
    }
    let name = filter_name.trim();
    if name.is_empty() {
        return Vec::new();
    }
    rows.into_iter()
        .filter(|row| {
            row.get(minifilter_operations::NAME)
                .is_some_and(|value| value.trim() == name)
        })
        .collect()
}

pub(crate) fn is_driver_connected() -> bool {
    crate::windows::kernel::driver_control::is_connected()
}

pub(crate) fn unloaded_drivers(
    source: crate::windows::kernel::drivers::UnloadedDriverSource,
) -> Result<crate::windows::kernel::drivers::UnloadedDriverList, AppError> {
    with_driver(|driver| driver.get_unloaded_drivers(source)).map_err(AppError::from)
}

pub(crate) fn driver_devices(driver: &str) -> Result<Vec<Vec<String>>, AppError> {
    with_driver(|control| control.get_driver_devices(driver)).map_err(AppError::from)
}

pub(crate) fn driver_io_dispatch(driver: &str) -> Result<Vec<Vec<String>>, AppError> {
    with_driver(|control| control.get_driver_io_dispatch(driver)).map_err(AppError::from)
}

pub(crate) fn driver_dispatch_enabled(
    driver: &str,
    function_code: &str,
    enabled: bool,
) -> Result<(), AppError> {
    with_driver(|control| control.set_driver_dispatch_enabled(driver, function_code, enabled))
        .map_err(AppError::from)
}

pub(crate) fn ndis_properties(
    fields: &crate::application::kernel::commands::NdisPropertiesFields,
) -> Result<Vec<(String, String)>, AppError> {
    with_driver(|control| {
        control.get_ndis_properties(
            &fields.block_type,
            &fields.block_address,
            &fields.next_block,
            &fields.related_block_object,
            &fields.driver_path,
            &fields.status,
            &fields.interface_index,
            &fields.name,
        )
    })
    .map_err(AppError::from)
}

pub(crate) fn thread_details(
    pid: u32,
    tid: u32,
) -> Result<opensysview_proto::ThreadDetailsResponse, AppError> {
    with_driver(|driver| driver.get_thread_details(pid, tid)).map_err(AppError::from)
}

pub(crate) fn dispatch_table_for_host(host: &str) -> Option<KernelTable> {
    match host {
        "table-afd" => Some(KernelTable::Afd),
        "table-tdx" => Some(KernelTable::Tdx),
        "table-nsiproxy" => Some(KernelTable::NsiProxy),
        "table-tcpip" => Some(KernelTable::Tcpip),
        _ => None,
    }
}

pub(crate) fn apply_notify_action(
    action: NotifyAction,
    payload: &crate::application::kernel::commands::NotifyActionPayload,
) -> Result<(), KernelError> {
    payload.apply(action)
}

pub(crate) fn apply_network_dispatch(
    table: KernelTable,
    target: &crate::application::kernel::commands::NetworkDispatchTarget,
    enabled: bool,
) -> Result<(), KernelError> {
    crate::application::kernel::commands::apply_network_dispatch(table, target, enabled)
}

pub(crate) fn apply_remove_gui_hook(
    spec: &crate::application::kernel::commands::GuiHookSpec,
) -> Result<(), KernelError> {
    crate::application::kernel::commands::apply_gui_hook_removal(spec)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minifilter_operation_rows_filter_by_object_then_name() {
        let rows = vec![
            vec![
                "FilterA".into(),
                "IRP_MJ_CREATE".into(),
                "0xFFFFF80000001000".into(),
                "-".into(),
                r"\SystemRoot\System32\drivers\a.sys".into(),
                "-".into(),
                "-".into(),
                "0xFFFFF80000002000".into(),
            ],
            vec![
                "FilterB".into(),
                "IRP_MJ_READ".into(),
                "-".into(),
                "0xFFFFF80000003000".into(),
                r"\SystemRoot\System32\drivers\b.sys".into(),
                "-".into(),
                "-".into(),
                "0xFFFFF80000004000".into(),
            ],
        ];
        let by_object = filter_minifilter_operation_rows(rows.clone(), "Wrong", "0xfffff80000004000");
        assert_eq!(by_object.len(), 1);
        assert_eq!(by_object[0][0], "FilterB");
        let by_name = filter_minifilter_operation_rows(rows.clone(), "FilterA", "-");
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0][1], "IRP_MJ_CREATE");
        let fallback_name = filter_minifilter_operation_rows(rows.clone(), "FilterA", "0x1");
        assert_eq!(fallback_name.len(), 1);
        assert_eq!(
            filter_minifilter_operation_rows(rows, "Missing", "0x2").len(),
            0
        );
    }

    #[test]
    fn kernel_table_backend_routes_user_mode_tables_and_driver_tables() {
        use crate::windows::kernel::table_rows::{KernelTableBackend, kernel_table_backend};
        assert_eq!(
            kernel_table_backend(KernelTable::WfpFilters),
            KernelTableBackend::UserWfpFilters
        );
        assert_eq!(
            kernel_table_backend(KernelTable::Spi),
            KernelTableBackend::UserSpi
        );
        for table in [
            KernelTable::Idt,
            KernelTable::Gdt,
            KernelTable::Ssdt,
            KernelTable::ShadowSsdt,
            KernelTable::NotifyMinifilters,
            KernelTable::MinifilterOperations,
            KernelTable::NotifyTimers,
            KernelTable::NotifyWorkers,
            KernelTable::DebugCallbacks,
            KernelTable::DebugExceptions,
            KernelTable::Ndis,
            KernelTable::WfpCallouts,
            KernelTable::SystemHandles,
            KernelTable::Afd,
            KernelTable::Tdx,
            KernelTable::NsiProxy,
            KernelTable::Tcpip,
        ] {
            assert_eq!(
                kernel_table_backend(table),
                KernelTableBackend::Driver,
                "{table:?}"
            );
        }
    }
}
