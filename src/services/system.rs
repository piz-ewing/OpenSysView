//! 系统检测的数据收集与报告导出。
use crate::application::error::{AppError, BackendError};
use crate::messages::tr;
use cpui::t;
use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Instant, SystemTime};

use serde_json::{Value, json};

use crate::domain::process::ProcessNode;
use crate::domain::process_details::{DetailTable, ProcessDetails, ProcessDetailsScope};
use crate::services::background::{CancelToken, Wake};
use crate::windows::kernel::driver_control::{KernelTable, with_driver};
use crate::windows::kernel::system::{kernel_status, memory_info, system_info};
use crate::windows::process::process::Collector;

/// 单个收集项的表格数据：带列名的多行记录，同时保留旧版 TXT/JSON 的 key-value 形式。
pub struct CollectTable {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub values: Vec<(String, String)>,
}

pub struct CollectDetail {
    pub category: String,
    pub item: String,
    pub table: CollectTable,
    pub error: Option<AppError>,
    pub elapsed_ms: u128,
}

pub struct CollectOutcome {
    pub rows: Arc<Vec<Vec<String>>>,
    pub details: Vec<CollectDetail>,
}

/// 数据收集实时进度，供 UI 线程在采集过程中增量显示结果与进度条。
#[derive(Debug, Clone, Default)]
pub struct CollectProgress {
    pub rows: Vec<Vec<String>>,
    pub done: usize,
    pub total: usize,
    pub revision: u64,
}

fn table_columns(key: &str) -> Vec<String> {
    static TABLES: OnceLock<HashMap<String, Vec<String>>> = OnceLock::new();
    let tables = TABLES.get_or_init(|| {
        let raw: HashMap<String, crate::data::TableDef> =
            serde_json::from_str(include_str!("../../assets/data/tables.json")).unwrap_or_default();
        raw.into_iter()
            .map(|(key, def)| {
                (
                    key,
                    def.cols.into_iter().map(|col| col.t).collect::<Vec<_>>(),
                )
            })
            .collect()
    });
    tables.get(key).cloned().unwrap_or_default()
}

fn row_table(mut columns: Vec<String>, rows: Vec<Vec<String>>) -> CollectTable {
    let width = rows.iter().map(Vec::len).max().unwrap_or(columns.len());
    if width < columns.len() {
        columns.truncate(width);
    } else {
        for index in columns.len()..width {
            columns.push(format!("列{}", index + 1));
        }
    }
    let values = rows
        .iter()
        .enumerate()
        .map(|(index, row)| (format!("[{}]", index + 1), row.join(" | ")))
        .collect();
    CollectTable {
        columns,
        rows,
        values,
    }
}

fn named_table(key: &str, rows: Vec<Vec<String>>) -> CollectTable {
    row_table(table_columns(key), rows)
}

fn key_value_table(values: Vec<(String, String)>) -> CollectTable {
    let rows = values
        .iter()
        .map(|(key, value)| vec![key.clone(), value.clone()])
        .collect();
    CollectTable {
        columns: vec!["key".to_owned(), "value".to_owned()],
        rows,
        values,
    }
}

fn object_table(fields: &[&str], objects: Vec<Vec<(String, String)>>) -> CollectTable {
    let columns = fields.iter().map(|field| (*field).to_owned()).collect();
    let rows = objects
        .iter()
        .map(|object| object.iter().map(|(_, value)| value.clone()).collect())
        .collect();
    let values = objects
        .iter()
        .enumerate()
        .map(|(index, object)| {
            let text = object
                .iter()
                .map(|(key, value)| format!("{key}: {value}"))
                .collect::<Vec<_>>()
                .join(" | ");
            (format!("[{}]", index + 1), text)
        })
        .collect();
    CollectTable {
        columns,
        rows,
        values,
    }
}

fn is_permission_denied(error: &AppError) -> bool {
    error.is_access_denied() || error.is_section_permission_denied()
}

fn failure_label(error: &AppError) -> String {
    let presented = crate::application::presenter::present_error(error);
    crate::application::presenter::format_message(&presented)
}

fn collect_task_label(category: &str, item: &str) -> String {
    format!("{} / {}", tr(category), tr(item))
}

/// 收集开始前即生成占位行，让结果表立即显示全部待收集项与“正在收集”状态。
pub fn initial_collect_rows(selected: &[(String, Vec<String>)]) -> Vec<Vec<String>> {
    let status = t!("collection_collecting").to_string();
    let mut rows = Vec::new();
    for (category, items) in selected {
        for item in items {
            rows.push(vec![
                collect_task_label(category, item),
                "-".to_owned(),
                "-".to_owned(),
                status.clone(),
            ]);
        }
    }
    rows
}

fn kernel_table(table: KernelTable) -> Result<CollectTable, AppError> {
    crate::windows::kernel::table_rows::kernel_table_rows(table)
        .map(|rows| named_table(table.table_key(), rows))
        .map_err(AppError::from)
}

fn flatten_tree_rows(nodes: &[crate::data::TreeNode], depth: usize, out: &mut Vec<Vec<String>>) {
    for node in nodes {
        let mut cells = node.cells.clone();
        if cells.is_empty() {
            cells.push(node.id.clone().unwrap_or_default());
        }
        if depth > 0
            && let Some(first) = cells.first_mut()
        {
            *first = format!("{}{}", "  ".repeat(depth), first);
        }
        out.push(cells);
        if let Some(children) = &node.children {
            flatten_tree_rows(children, depth + 1, out);
        }
    }
}

fn tree_rows(nodes: &[crate::data::TreeNode]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    flatten_tree_rows(nodes, 0, &mut out);
    out
}

fn process_snapshot_nodes() -> Result<Vec<ProcessNode>, AppError> {
    let cancel = std::sync::atomic::AtomicBool::new(false);
    Collector::default()
        .collect_with_cancel(false, &cancel)
        .map(|sample| sample.processes)
        .map_err(|error| AppError::backend_other(error.to_string()))
}

fn flatten_process_entries(nodes: &[ProcessNode], out: &mut Vec<(u32, String)>) {
    for node in nodes {
        if let Ok(pid) = node.pid.parse::<u32>() {
            out.push((pid, node.name.clone()));
        }
        flatten_process_entries(&node.children, out);
    }
}

fn process_entries(processes: Option<&[ProcessNode]>) -> Result<Vec<(u32, String)>, AppError> {
    if let Some(nodes) = processes {
        let mut out = Vec::new();
        flatten_process_entries(nodes, &mut out);
        return Ok(out);
    }
    crate::windows::process::process::snapshot_processes()
        .map(|snapshot| {
            snapshot
                .into_iter()
                .map(|(pid, _, name)| (pid, name))
                .collect()
        })
        .map_err(|error| AppError::io("snapshot processes", error))
}

fn flatten_process_list(nodes: &[ProcessNode], out: &mut Vec<Vec<String>>) {
    fn walk(nodes: &[ProcessNode], rows: &mut Vec<Vec<String>>) {
        for node in nodes {
            rows.push(node.cells_of());
            walk(&node.children, rows);
        }
    }
    let start = out.len();
    walk(nodes, out);
    out[start..].sort_by_key(|row| {
        row.get(1)
            .and_then(|pid| pid.parse::<u32>().ok())
            .unwrap_or(u32::MAX)
    });
}

fn prefixed_rows(label: &str, table: &DetailTable) -> Vec<Vec<String>> {
    table
        .rows
        .iter()
        .map(|row| {
            let mut out = Vec::with_capacity(row.len() + 1);
            out.push(label.to_owned());
            out.extend(row.iter().cloned());
            out
        })
        .collect()
}

fn aggregate_processes<F>(
    processes: Option<&[ProcessNode]>,
    cancel: Option<&CancelToken>,
    mut collect: F,
) -> Result<Vec<Vec<String>>, AppError>
where
    F: FnMut(u32, &str) -> Vec<Vec<String>>,
{
    let mut out = Vec::new();
    for (pid, name) in process_entries(processes)? {
        if cancel.is_some_and(|token| token.is_cancelled()) {
            break;
        }
        if pid == 0 {
            continue;
        }
        let label = format!("{name}({pid})");
        out.extend(collect(pid, &label));
    }
    Ok(out)
}

fn prefixed_columns(base: &DetailTable) -> Vec<String> {
    let mut columns = Vec::with_capacity(base.columns.len() + 1);
    columns.push("进程".to_owned());
    columns.extend(base.columns.iter().map(|(name, _)| name.clone()));
    columns
}

fn process_detail_values<F>(
    scope: ProcessDetailsScope,
    base: fn() -> DetailTable,
    pick: F,
    processes: Option<&[ProcessNode]>,
    cancel: Option<&CancelToken>,
) -> Result<CollectTable, AppError>
where
    F: Fn(&ProcessDetails) -> Arc<DetailTable>,
{
    let columns = prefixed_columns(&base());
    let rows = aggregate_processes(processes, cancel, |pid, label| {
        let query = match cancel {
            Some(token) => crate::windows::process::process_details::query_scoped_cancellable(
                pid, scope, token,
            ),
            None => crate::windows::process::process_details::query_scoped(pid, scope),
        };
        query
            .map(|details| prefixed_rows(label, &pick(&details)))
            .unwrap_or_default()
    })?;
    Ok(row_table(columns, rows))
}

fn process_handles_table(
    processes: Option<&[ProcessNode]>,
    cancel: Option<&CancelToken>,
) -> Result<CollectTable, AppError> {
    let columns = prefixed_columns(&crate::domain::process_details::handles_table());
    let rows = aggregate_processes(processes, cancel, |pid, label| {
        let (table, _) = crate::windows::process::process_details::query_handles(pid);
        prefixed_rows(label, &table)
    })?;
    Ok(row_table(columns, rows))
}

fn process_memory_table(
    processes: Option<&[ProcessNode]>,
    cancel: Option<&CancelToken>,
) -> Result<CollectTable, AppError> {
    let columns = prefixed_columns(&crate::domain::process_details::memory_table());
    let rows = aggregate_processes(processes, cancel, |pid, label| {
        let token = cancel.cloned().unwrap_or_default();
        let (table, _) =
            crate::windows::process::process_details::query_memory_cancellable(pid, &token);
        prefixed_rows(label, &table)
    })?;
    Ok(row_table(columns, rows))
}

fn process_token_table(
    processes: Option<&[ProcessNode]>,
    cancel: Option<&CancelToken>,
) -> Result<CollectTable, AppError> {
    let rows = aggregate_processes(processes, cancel, |pid, label| {
        let query = match cancel {
            Some(token) => crate::windows::process::process_details::query_scoped_cancellable(
                pid,
                ProcessDetailsScope::SECURITY,
                token,
            ),
            None => crate::windows::process::process_details::query_scoped(
                pid,
                ProcessDetailsScope::SECURITY,
            ),
        };
        query
            .map(|details| {
                let mut rows = Vec::new();
                for (name, value) in [
                    ("User", details.security_user.as_str()),
                    ("SID", details.security_sid.as_str()),
                    ("Session", details.security_session.as_str()),
                    ("Integrity", details.security_integrity.as_str()),
                ] {
                    rows.push(vec![
                        label.to_owned(),
                        "账户".to_owned(),
                        name.to_owned(),
                        value.to_owned(),
                        String::new(),
                    ]);
                }
                for row in &details.groups.rows {
                    rows.push(vec![
                        label.to_owned(),
                        "组".to_owned(),
                        row.first().cloned().unwrap_or_default(),
                        row.get(1).cloned().unwrap_or_default(),
                        String::new(),
                    ]);
                }
                for row in &details.privileges.rows {
                    rows.push(vec![
                        label.to_owned(),
                        "特权".to_owned(),
                        row.first().cloned().unwrap_or_default(),
                        row.get(1).cloned().unwrap_or_default(),
                        row.get(2).cloned().unwrap_or_default(),
                    ]);
                }
                rows
            })
            .unwrap_or_default()
    })?;
    let columns = ["进程", "类别", "名称", "值", "描述"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    Ok(row_table(columns, rows))
}

fn hyperv_table(data: crate::windows::security::security::HyperVData) -> CollectTable {
    let columns: Vec<String> = [
        "类别",
        "名称",
        "值",
        "状态",
        "描述",
        "用户",
        "路径",
        "命令行",
    ]
    .iter()
    .map(|name| (*name).to_owned())
    .collect();
    let width = columns.len();
    let pad = |cells: Vec<String>| -> Vec<String> {
        let mut row = cells;
        row.resize(width, String::new());
        row
    };
    let mut rows = Vec::new();
    rows.push(pad(vec![
        "摘要".to_owned(),
        "Hyper-V".to_owned(),
        data.summary,
    ]));
    for node in tree_rows(&data.info) {
        rows.push(pad(vec![
            "信息".to_owned(),
            node.first().cloned().unwrap_or_default(),
            node.get(1).cloned().unwrap_or_default(),
            String::new(),
            node.get(2).cloned().unwrap_or_default(),
        ]));
    }
    for node in tree_rows(&data.hyper) {
        rows.push(pad(vec![
            "接口".to_owned(),
            node.first().cloned().unwrap_or_default(),
            node.get(1).cloned().unwrap_or_default(),
            node.get(2).cloned().unwrap_or_default(),
            node.get(3).cloned().unwrap_or_default(),
        ]));
    }
    for node in tree_rows(&data.security) {
        rows.push(pad(vec![
            "安全特性".to_owned(),
            node.first().cloned().unwrap_or_default(),
            node.get(1).cloned().unwrap_or_default(),
            String::new(),
            node.get(2).cloned().unwrap_or_default(),
        ]));
    }
    for process in data.processes {
        rows.push(pad(vec![
            "进程".to_owned(),
            process.first().cloned().unwrap_or_default(),
            process.get(1).cloned().unwrap_or_default(),
            process.get(2).cloned().unwrap_or_default(),
            String::new(),
            process.get(3).cloned().unwrap_or_default(),
            process.get(4).cloned().unwrap_or_default(),
            process.get(5).cloned().unwrap_or_default(),
        ]));
    }
    row_table(columns, rows)
}

fn app_result<T, E: Into<AppError>>(result: Result<T, E>) -> Result<T, AppError> {
    result.map_err(Into::into)
}

#[derive(Default)]
struct CollectCache {
    services: Mutex<Option<Vec<crate::windows::security::services::ServiceEntry>>>,
}

impl CollectCache {
    fn services(
        &self,
    ) -> Result<Vec<crate::windows::security::services::ServiceEntry>, BackendError> {
        let mut guard = self
            .services
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        if let Some(entries) = guard.as_ref() {
            return Ok(entries.clone());
        }
        let entries = crate::windows::security::services::list_services()?;
        *guard = Some(entries.clone());
        Ok(entries)
    }
}

fn collect_item(
    item: &str,
    processes: Option<&[ProcessNode]>,
    cancel: Option<&CancelToken>,
    cache: &CollectCache,
) -> Result<CollectTable, AppError> {
    let result: Result<CollectTable, AppError> = match item {
        "系统信息" => Ok::<_, AppError>(key_value_table(system_info())),
        "内核状态" => Ok::<_, AppError>(key_value_table(kernel_status())),
        "内存" => Ok::<_, AppError>(key_value_table(memory_info())),
        "进程列表（平铺）" => app_result({
            let mut rows = Vec::new();
            if let Some(nodes) = processes {
                flatten_process_list(nodes, &mut rows);
            } else {
                flatten_process_list(&process_snapshot_nodes()?, &mut rows);
            }
            Ok::<_, AppError>(named_table("process", rows))
        }),
        "进程模块" => app_result(process_detail_values(
            ProcessDetailsScope::MODULES,
            crate::domain::process_details::modules_table,
            |d| Arc::clone(&d.modules),
            processes,
            cancel,
        )),
        "进程线程" => app_result(process_detail_values(
            ProcessDetailsScope::THREADS,
            crate::domain::process_details::threads_table,
            |d| Arc::clone(&d.threads),
            processes,
            cancel,
        )),
        "进程窗口" => app_result(process_detail_values(
            ProcessDetailsScope::WINDOWS,
            crate::domain::process_details::windows_table,
            |d| Arc::clone(&d.windows),
            processes,
            cancel,
        )),
        "进程环境变量" => app_result(process_detail_values(
            ProcessDetailsScope::ENV,
            crate::domain::process_details::env_table,
            |d| Arc::clone(&d.env),
            processes,
            cancel,
        )),
        "进程内核回调表" => app_result(process_detail_values(
            ProcessDetailsScope::KCB,
            crate::domain::process_details::kcb_table,
            |d| Arc::clone(&d.kcb),
            processes,
            cancel,
        )),
        "进程令牌" => app_result(process_token_table(processes, cancel)),
        "进程句柄" => app_result(process_handles_table(processes, cancel)),
        "进程内存区域" => app_result(process_memory_table(processes, cancel)),
        "进程服务" => app_result(cache.services().map(|entries| {
            named_table(
                "services",
                crate::windows::security::services::service_rows_from(entries).rows,
            )
        })),
        "磁盘" => app_result(
            crate::windows::kernel::hardware::disk_info().map(|objects| {
                object_table(
                    &[
                        "Model",
                        "InterfaceType",
                        "Size",
                        "SerialNumber",
                        "Partitions",
                    ],
                    objects,
                )
            }),
        ),
        "卷" => app_result(
            crate::windows::kernel::hardware::volume_info().map(|objects| {
                object_table(
                    &[
                        "DeviceID",
                        "DriveType",
                        "FileSystem",
                        "Size",
                        "FreeSpace",
                        "VolumeName",
                    ],
                    objects,
                )
            }),
        ),
        "分区" => app_result(
            crate::windows::kernel::hardware::partition_info().map(|objects| {
                object_table(
                    &[
                        "DeviceID",
                        "DiskIndex",
                        "PartitionType",
                        "Size",
                        "StartingOffset",
                    ],
                    objects,
                )
            }),
        ),
        "最近文件" => app_result(crate::windows::storage::storage::recent_files().map(
            |rows| {
                let columns = ["名称", "目标路径", "大小", "修改时间"]
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect();
                row_table(columns, rows)
            },
        )),
        "启动项" => app_result(
            crate::windows::security::startup::startup_tree()
                .map(|nodes| named_table("startupItems", tree_rows(&nodes))),
        ),
        "计划任务" => app_result(
            crate::windows::security::tasks::task_list()
                .map(|list| named_table("tasks", list.rows)),
        ),
        "服务" => app_result(cache.services().map(|entries| {
            named_table(
                "services",
                crate::windows::security::services::service_rows_from(entries).rows,
            )
        })),
        "镜像劫持" => app_result(
            crate::windows::security::startup::hijack_tree()
                .map(|nodes| named_table("hijack", tree_rows(&nodes))),
        ),
        "驱动服务" => app_result(cache.services().map(|entries| {
            let rows = crate::windows::security::services::service_rows_from(entries)
                .rows
                .into_iter()
                .filter(|row| row.get(2).is_some_and(|kind| kind.contains("驱动")))
                .collect();
            named_table("services", rows)
        })),
        "驱动列表" | "内核模块" => app_result(
            crate::windows::kernel::drivers::loaded_drivers()
                .map(|list| named_table("drivers", list.rows)),
        ),
        "已卸载驱动" => app_result(
            with_driver(|driver| {
                driver.get_unloaded_drivers(
                    crate::windows::kernel::drivers::UnloadedDriverSource::MmUnloadedDrivers,
                )
            })
            .map(|list| named_table("unloadedDrivers", list.rows)),
        ),
        "SSDT" => app_result(kernel_table(KernelTable::Ssdt)),
        "ShadowSSDT" => app_result(kernel_table(KernelTable::ShadowSsdt)),
        "IDT" => app_result(kernel_table(KernelTable::Idt)),
        "GDT" => app_result(kernel_table(KernelTable::Gdt)),
        "Callbacks" => app_result(kernel_table(KernelTable::NotifyCallbacks)),
        "调试回调" => app_result(kernel_table(KernelTable::DebugCallbacks)),
        "异常回调" => app_result(kernel_table(KernelTable::DebugExceptions)),
        "微过滤器" => app_result(kernel_table(KernelTable::NotifyMinifilters)),
        "内核定时器" => app_result(kernel_table(KernelTable::NotifyTimers)),
        "工作线程" => app_result(kernel_table(KernelTable::NotifyWorkers)),
        "句柄表" => app_result(kernel_table(KernelTable::SystemHandles)),
        "内核热键" => app_result(kernel_table(KernelTable::Hotkeys)),
        "对象类型" => app_result(
            crate::windows::system::objects::object_types()
                .map(|rows| named_table("objTypes", rows)),
        ),
        "对象区" => app_result(
            crate::windows::system::objects::memory_sections()
                .map(|rows| named_table("objSections", rows)),
        ),
        "系统线程" => Ok::<_, AppError>(named_table(
            "notifySysThreads",
            crate::windows::process::system_threads::system_threads(),
        )),
        "端口" => app_result(
            crate::windows::network::network::port_rows().map(|rows| named_table("ports", rows)),
        ),
        "路由表" => app_result(
            crate::windows::network::network::route_rows().map(|rows| named_table("routes", rows)),
        ),
        "WFP过滤器" => app_result(
            crate::windows::network::wfp::filter_rows().map(|rows| named_table("wfpFilters", rows)),
        ),
        "WFP回调" => app_result(kernel_table(KernelTable::WfpCallouts)),
        "AFD" => app_result(kernel_table(KernelTable::Afd)),
        "TCP/IP" => app_result(kernel_table(KernelTable::Tcpip)),
        "NDIS" => app_result(kernel_table(KernelTable::Ndis)),
        "SPI" => app_result(
            crate::windows::network::spi::rows().map(|list| named_table("spi", list.rows)),
        ),
        "杀毒软件" => app_result(
            crate::windows::security::security::antivirus_products()
                .map(|rows| named_table("av", rows)),
        ),
        "防火墙" => app_result(
            crate::windows::network::network::firewall_rule_rows()
                .map(|list| named_table("firewall", list.rows)),
        ),
        "系统更新" => app_result(
            crate::windows::security::security::update_pause_rows()
                .map(|rows| named_table("kupdate", rows)),
        ),
        "Defender" => app_result(cache.services().map(|entries| {
            named_table(
                "defender",
                crate::windows::security::services::defender_service_rows_from(entries),
            )
        })),
        "Hyper-V" => {
            app_result(crate::windows::security::security::hyperv_status().map(hyperv_table))
        }
        _ => Err(AppError::backend_other(format!(
            "unsupported collection item: {item}"
        ))),
    };
    result
}

pub fn collect_with_progress(
    selected: &[(String, Vec<String>)],
    progress: Arc<Mutex<CollectProgress>>,
    wake: Option<Wake>,
    processes: Option<Vec<ProcessNode>>,
    cancel: CancelToken,
) -> CollectOutcome {
    let total: usize = selected.iter().map(|(_, items)| items.len()).sum();
    if let Ok(mut state) = progress.lock() {
        *state = CollectProgress {
            rows: initial_collect_rows(selected),
            done: 0,
            total,
            revision: 0,
        };
    }
    collect_inner(
        selected,
        Some(&progress),
        wake.as_ref(),
        processes.as_deref(),
        Some(&cancel),
    )
}

fn collect_inner(
    selected: &[(String, Vec<String>)],
    progress: Option<&Arc<Mutex<CollectProgress>>>,
    wake: Option<&Wake>,
    processes: Option<&[ProcessNode]>,
    cancel: Option<&CancelToken>,
) -> CollectOutcome {
    let mut tasks: Vec<(String, String)> = Vec::new();
    for (category, items) in selected {
        for item in items {
            tasks.push((category.clone(), item.clone()));
        }
    }
    let total = tasks.len();
    if total == 0 {
        return CollectOutcome {
            rows: Arc::new(Vec::new()),
            details: Vec::new(),
        };
    }
    if let Some(progress) = progress
        && let Ok(mut state) = progress.lock()
    {
        state.total = total;
    }
    let labels: Vec<String> = tasks
        .iter()
        .map(|(category, item)| collect_task_label(category, item))
        .collect();
    let slots: Mutex<Vec<Option<(Vec<String>, CollectDetail)>>> =
        Mutex::new((0..total).map(|_| None).collect());
    let cache = CollectCache::default();
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(total);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    if cancel.is_some_and(|token| token.is_cancelled()) {
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= total {
                        break;
                    }
                    let (category, item) = &tasks[index];
                    let started = Instant::now();
                    let result = collect_item(item, processes, cancel, &cache);
                    if cancel.is_some_and(|token| token.is_cancelled()) {
                        break;
                    }
                    let elapsed_ms = started.elapsed().as_millis().max(1);
                    let label = labels[index].clone();
                    let (row, detail) = match result {
                        Ok(table) => {
                            let count = table.rows.len();
                            (
                                vec![
                                    label,
                                    count.to_string(),
                                    format!("{elapsed_ms} ms"),
                                    t!("succeeded").to_string(),
                                ],
                                CollectDetail {
                                    category: category.clone(),
                                    item: item.clone(),
                                    table,
                                    error: None,
                                    elapsed_ms,
                                },
                            )
                        }
                        Err(error) => {
                            log::warn!("系统检测项未采集：{error}");
                            let reason = failure_label(&error);
                            (
                                vec![
                                    label,
                                    "-".to_owned(),
                                    format!("{elapsed_ms} ms"),
                                    format!("{}: {reason}", t!("collect_failed")),
                                ],
                                CollectDetail {
                                    category: category.clone(),
                                    item: item.clone(),
                                    table: CollectTable {
                                        columns: Vec::new(),
                                        rows: Vec::new(),
                                        values: Vec::new(),
                                    },
                                    error: Some(error),
                                    elapsed_ms,
                                },
                            )
                        }
                    };
                    {
                        let mut slots = slots.lock().unwrap_or_else(|e| e.into_inner());
                        slots[index] = Some((row.clone(), detail));
                    }
                    if let Some(progress) = progress {
                        if let Ok(mut state) = progress.lock() {
                            if let Some(slot) = state.rows.get_mut(index) {
                                *slot = row;
                            } else {
                                state.rows.push(row);
                            }
                            state.done = state.done.saturating_add(1);
                            state.revision = state.revision.wrapping_add(1);
                        }
                        if let Some(wake) = wake {
                            wake();
                        }
                    }
                }
            });
        }
    });
    let mut rows = Vec::with_capacity(total);
    let mut details = Vec::with_capacity(total);
    let mut slots = slots.into_inner().unwrap_or_else(|e| e.into_inner());
    for (index, entry) in slots.drain(..).enumerate() {
        if let Some((row, detail)) = entry {
            rows.push(row);
            details.push(detail);
        } else if let Some(label) = labels.get(index) {
            rows.push(vec![
                label.clone(),
                "-".to_owned(),
                "-".to_owned(),
                t!("collection_stopped").to_string(),
            ]);
        }
    }
    CollectOutcome {
        rows: Arc::new(rows),
        details,
    }
}

impl CollectOutcome {
    pub fn text_report(&self) -> String {
        let mut output = format!(
            "OpenSysView {}\r\n\r\n",
            t!("system_check_report").to_string()
        );
        for detail in &self.details {
            output.push_str(&format!(
                "[{}] {}\r\n",
                tr(&detail.category),
                tr(&detail.item)
            ));
            if let Some(error) = &detail.error {
                output.push_str(&format!("  {}\r\n", failure_label(error)));
            } else if detail.table.values.is_empty() {
                output.push_str(&format!("  {}\r\n", t!("no_data").to_string()));
            } else {
                for (key, value) in &detail.table.values {
                    output.push_str(&format!("  {key}: {value}\r\n"));
                }
            }
            output.push_str("\r\n");
        }
        output
    }

    pub fn json_value(&self) -> Value {
        let sections: Vec<Value> = self
            .details
            .iter()
            .map(|detail| {
                let data: serde_json::Map<String, Value> = detail
                    .table
                    .values
                    .iter()
                    .map(|(key, value)| (key.clone(), Value::String(value.clone())))
                    .collect();
                let (status, message) = match &detail.error {
                    None => ("ok", None),
                    Some(error) => {
                        let status = if is_permission_denied(error) {
                            "permission_denied"
                        } else {
                            "failed"
                        };
                        (status, Some(failure_label(error)))
                    }
                };
                json!({
                    "category": tr(&detail.category),
                    "item": tr(&detail.item),
                    "status": status,
                    "error": message,
                    "data": data,
                })
            })
            .collect();
        json!({ "tool": "OpenSysView", "version": env!("CARGO_PKG_VERSION"), "sections": sections })
    }

    pub fn json_report(&self) -> String {
        serde_json::to_string_pretty(&self.json_value()).unwrap_or_else(|_| "{}".into())
    }

    pub fn html_report(&self) -> String {
        let mut output = String::from(
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>OpenSysView数据报告</title>\n\
             <style>body{font-family:Consolas,'Courier New',monospace;font-size:13px;margin:16px;color:#202124;background:#fff}\
             h1,h2,h3{color:#1f3f6d;margin:0 0 10px}h1{font-size:20px}h3{font-size:16px}\
             .meta{color:#606b7a;font-size:12px;margin-bottom:14px}\
             table{border-collapse:collapse;max-width:100%}\
             th,td{border:1px solid #d0d4dc;padding:3px 8px;text-align:left;white-space:nowrap}\
             th{background:#2b579a;color:#fff;position:sticky;top:0}\
             tr:nth-child(even){background:#f4f6fa}\
             nav{border:1px solid #d0d4dc;background:#f8f9fb;padding:9px 12px;margin:0 0 14px}\
             nav b{color:#1f3f6d}nav a{color:#2b579a;text-decoration:none;margin-right:14px;line-height:1.9}\
             nav a:hover{text-decoration:underline}\
             .tools{position:fixed;top:12px;right:16px;z-index:10}\
             .tools button{font:inherit;background:#2b579a;color:#fff;border:1px solid #214477;padding:4px 10px;margin-left:5px;cursor:pointer}\
             .tools button:hover{background:#214477}\
             details{border:1px solid #d0d4dc;margin:8px 0;background:#fff}\
             summary{cursor:pointer;padding:7px 10px;background:#eef2f8;font-weight:600;color:#1f3f6d}\
             summary:hover{background:#e2e8f1}summary small{color:#606b7a;font-weight:400}\
             .wrap{padding:8px;overflow:auto}.wrap table{width:100%}\
             .err{color:#b42318;padding:7px 10px}</style>\n</head><body id=\"top\">\n",
        );
        output.push_str(
            "<div class=\"tools\"><button onclick=\"var d=document.querySelectorAll('details');for(var i=0;i<d.length;i++)d[i].open=true\">展开全部</button><button onclick=\"var d=document.querySelectorAll('details');for(var i=0;i<d.length;i++)d[i].open=false\">折叠全部</button><button onclick=\"window.scrollTo(0,0)\">回到顶部</button></div>\n",
        );
        output.push_str("<h1>OpenSysView数据报告</h1>\n");
        let now_ticks = system_time_to_ticks(SystemTime::now());
        let now_text = crate::windows::format_local_filetime_dash(now_ticks);
        let host = env::var("COMPUTERNAME").unwrap_or_else(|_| "-".to_owned());
        output.push_str(&format!(
            "<div class=\"meta\">{} &middot; {} &middot; v{}</div>\n",
            html_escape::encode_quoted_attribute(&now_text),
            html_escape::encode_quoted_attribute(&host),
            env!("CARGO_PKG_VERSION")
        ));
        output.push_str("<nav><b>目录</b><br/>");
        for (index, detail) in self.details.iter().enumerate() {
            output.push_str(&format!(
                "<a href=\"#sec{index}\" onclick=\"document.getElementById('sec{index}').open=true\">{} <small>({})</small></a>",
                html_escape::encode_quoted_attribute(tr(&detail.item).as_ref()),
                detail.table.rows.len()
            ));
        }
        output.push_str("</nav>\n");
        for (index, detail) in self.details.iter().enumerate() {
            output.push_str(&format!(
                "<details id=\"sec{index}\"><summary>{} / {} <small>({}, {} ms)</small></summary>\n",
                html_escape::encode_quoted_attribute(tr(&detail.category).as_ref()),
                html_escape::encode_quoted_attribute(tr(&detail.item).as_ref()),
                detail.table.rows.len(),
                detail.elapsed_ms
            ));
            if let Some(error) = &detail.error {
                let message = failure_label(error);
                output.push_str(&format!(
                    "<p class=\"err\">{}</p></details>\n",
                    html_escape::encode_quoted_attribute(&message)
                ));
                continue;
            }
            output.push_str("<div class=\"wrap\"><table><thead><tr>");
            for column in &detail.table.columns {
                output.push_str(&format!(
                    "<th>{}</th>",
                    html_escape::encode_quoted_attribute(column)
                ));
            }
            output.push_str("</tr></thead><tbody>\n");
            for row in &detail.table.rows {
                output.push_str("<tr>");
                for column_index in 0..detail.table.columns.len() {
                    let cell = row
                        .get(column_index)
                        .map(String::as_str)
                        .unwrap_or_default();
                    output.push_str(&format!(
                        "<td>{}</td>",
                        html_escape::encode_quoted_attribute(cell)
                    ));
                }
                output.push_str("</tr>\n");
            }
            output.push_str("</tbody></table></div></details>\n");
        }
        output.push_str("</body></html>");
        output
    }
}

pub fn timestamp() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut time = SYSTEMTIME::default();
    unsafe { GetLocalTime(&mut time) };
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}",
        time.wYear, time.wMonth, time.wDay, time.wHour, time.wMinute, time.wSecond
    )
}

pub fn report_dir() -> PathBuf {
    env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Desktop")
}

fn system_time_to_ticks(time: SystemTime) -> u64 {
    crate::domain::time::system_time_to_filetime_ticks(time)
}

fn format_report_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// 扫描报告目录中的历史报告，按修改时间倒序返回 `[时间, 名称, 大小, 路径]`。
pub fn scan_report_history() -> Vec<Vec<String>> {
    let directory = report_dir();
    let Ok(entries) = fs::read_dir(&directory) else {
        return Vec::new();
    };
    let mut reports: Vec<(u64, Vec<String>)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if !(name.starts_with("OpenSysView-Report-") || name.starts_with("OpenSysViewReport_")) {
            continue;
        }
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        let ticks = metadata
            .modified()
            .ok()
            .map(system_time_to_ticks)
            .unwrap_or(0);
        let time = if ticks == 0 {
            "-".to_owned()
        } else {
            crate::windows::format_local_filetime_dash(ticks)
        };
        reports.push((
            ticks,
            vec![
                time,
                name.to_owned(),
                format_report_size(metadata.len()),
                path.display().to_string(),
            ],
        ));
    }
    reports.sort_by(|left, right| right.0.cmp(&left.0));
    reports.into_iter().map(|(_, row)| row).collect()
}
