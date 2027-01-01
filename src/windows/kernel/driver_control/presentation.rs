//! Kernel table row enrichment and formatting.

use crate::application::error::KernelError;
use crate::windows::process::process_details::{VersionInfo, file_version_info, module_dos_path};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use super::{KernelTable, with_driver};

pub(super) fn enrich_module_table_rows(table: KernelTable, rows: &mut [Vec<String>]) {
    use crate::domain::kernel_columns::{
        debug_callbacks, debug_exceptions, gui_event_hooks, gui_message_hooks,
        gui_window_timers, idt, minifilter_operations, ndis, net_dispatch, notify_callbacks,
        notify_filters, notify_minifilters, notify_timers, notify_workers, object_callbacks, ssdt,
        wfp_callouts,
    };
    match table {
        KernelTable::NotifyMinifilters => enrich_table_rows(
            rows,
            notify_minifilters::DRIVER_PATH,
            notify_minifilters::COMPANY,
            notify_minifilters::DESCRIPTION,
        ),
        KernelTable::MinifilterOperations => enrich_table_rows(
            rows,
            minifilter_operations::DRIVER_PATH,
            minifilter_operations::COMPANY,
            minifilter_operations::DESCRIPTION,
        ),
        KernelTable::NotifyCallbacks => enrich_table_rows(
            rows,
            notify_callbacks::PATH,
            notify_callbacks::COMPANY,
            notify_callbacks::DESCRIPTION,
        ),
        KernelTable::ObjectCallbacks => enrich_table_rows(
            rows,
            object_callbacks::PATH,
            object_callbacks::COMPANY,
            object_callbacks::DESCRIPTION,
        ),
        KernelTable::NotifyFilters => {
            normalize_module_path_column(rows, notify_filters::DRIVER_PATH)
        }
        KernelTable::Idt => enrich_table_rows(
            rows,
            idt::PATH,
            idt::COMPANY,
            idt::DESCRIPTION,
        ),
        KernelTable::Ssdt | KernelTable::ShadowSsdt => enrich_table_rows(
            rows,
            ssdt::PATH,
            ssdt::COMPANY,
            ssdt::DESCRIPTION,
        ),
        KernelTable::NotifyTimers => enrich_table_rows(
            rows,
            notify_timers::DRIVER_PATH,
            notify_timers::COMPANY,
            notify_timers::DESCRIPTION,
        ),
        KernelTable::NotifyWorkers => enrich_table_rows(
            rows,
            notify_workers::DRIVER_PATH,
            notify_workers::COMPANY,
            notify_workers::DESCRIPTION,
        ),
        KernelTable::DebugCallbacks => enrich_table_rows(
            rows,
            debug_callbacks::PATH,
            debug_callbacks::COMPANY,
            debug_callbacks::DESCRIPTION,
        ),
        KernelTable::DebugExceptions => enrich_table_rows(
            rows,
            debug_exceptions::PATH,
            debug_exceptions::COMPANY,
            debug_exceptions::DESCRIPTION,
        ),
        KernelTable::WfpCallouts => enrich_table_rows(
            rows,
            wfp_callouts::DRIVER_PATH,
            wfp_callouts::COMPANY,
            wfp_callouts::DESCRIPTION,
        ),
        KernelTable::Hotkeys => enrich_hotkey_rows(rows),
        KernelTable::GuiMessageHooks => enrich_gui_rows(
            rows,
            GuiEnrichLayout {
                module_col: gui_message_hooks::MODULE,
                function_col: gui_message_hooks::ADDRESS,
                pid_col: gui_message_hooks::PID,
                process_col: Some(gui_message_hooks::PROCESS),
                path_col: None,
            },
        ),
        KernelTable::GuiEventHooks => enrich_gui_rows(
            rows,
            GuiEnrichLayout {
                module_col: gui_event_hooks::MODULE,
                function_col: gui_event_hooks::ADDRESS,
                pid_col: gui_event_hooks::PID,
                process_col: Some(gui_event_hooks::PROCESS),
                path_col: None,
            },
        ),
        KernelTable::GuiWindowTimers => enrich_gui_rows(
            rows,
            GuiEnrichLayout {
                module_col: gui_window_timers::MODULE,
                function_col: gui_window_timers::ADDRESS,
                pid_col: gui_window_timers::PID,
                process_col: None,
                path_col: Some(gui_window_timers::PATH),
            },
        ),
        KernelTable::GuiHandles => enrich_gui_handle_rows(rows),
        KernelTable::Ndis => normalize_module_path_column(rows, ndis::DRIVER_PATH),
        KernelTable::Afd | KernelTable::Tdx | KernelTable::NsiProxy | KernelTable::Tcpip => {
            enrich_table_rows(
                rows,
                net_dispatch::DRIVER_PATH,
                net_dispatch::COMPANY,
                net_dispatch::DESCRIPTION,
            )
        }
        _ => {}
    }
}

pub(crate) const SYSTEM_HANDLES_TABLE_LIMIT: usize = 4096;

pub(crate) fn query_system_handles_rows(
    pid: u32,
    offset: u32,
    limit: usize,
) -> Result<(u32, Vec<Vec<String>>), KernelError> {
    if limit == 0 {
        return Ok((0, Vec::new()));
    }
    let first_take = limit.min(opensysview_proto::MAX_SYSTEM_HANDLES_PAGE as usize) as u32;
    let (header, first_page) = with_driver(|driver| {
        driver.query_system_handles(offset, first_take, pid, offset == 0)
    })?;
    let total = header.total;
    let mut entries = first_page;
    let mut cursor = header.next_cursor;
    while entries.len() < limit && cursor != 0 {
        let take = (limit - entries.len()).min(opensysview_proto::MAX_SYSTEM_HANDLES_PAGE as usize)
            as u32;
        let (next_header, page) =
            with_driver(|driver| driver.query_system_handles(cursor, take, pid, false))?;
        if page.is_empty() {
            break;
        }
        let next_cursor = next_header.next_cursor;
        if next_cursor != 0 && next_cursor <= cursor {
            return Err(KernelError::Protocol(
                "system handles cursor did not advance".into(),
            ));
        }
        entries.extend(page);
        cursor = next_cursor;
        if entries.len() >= total as usize {
            break;
        }
    }
    Ok((total, system_handle_rows(&entries)))
}

pub(crate) fn system_handle_rows(
    entries: &[opensysview_proto::SystemHandlesEntry],
) -> Vec<Vec<String>> {
    let type_names = crate::windows::process::process_handles::query_object_types();
    let process_names: HashMap<u32, String> =
        crate::windows::process::process::snapshot_processes()
            .map(|items| items.into_iter().map(|(pid, _, name)| (pid, name)).collect())
            .unwrap_or_default();
    format_system_handle_rows(entries, &process_names, &type_names)
}

pub(super) fn format_system_handle_rows(
    entries: &[opensysview_proto::SystemHandlesEntry],
    process_names: &HashMap<u32, String>,
    type_names: &HashMap<u16, String>,
) -> Vec<Vec<String>> {
    use crate::domain::kernel_columns::kernel_handles;
    entries
        .iter()
        .map(|entry| {
            let process = process_names
                .get(&entry.pid)
                .cloned()
                .unwrap_or_else(|| "-".to_owned());
            let kind = type_names
                .get(&entry.type_index)
                .cloned()
                .unwrap_or_else(|| format!("Type #{}", entry.type_index));
            let mut row = vec![String::new(); kernel_handles::HEADERS.len()];
            row[kernel_handles::PID] = entry.pid.to_string();
            row[kernel_handles::PROCESS] = process;
            row[kernel_handles::HANDLE] = format!("0x{:X}", entry.handle);
            row[kernel_handles::KIND] = kind;
            row[kernel_handles::ACCESS] = format!("0x{:X}", entry.access);
            row[kernel_handles::ATTRIBUTES] = format!("0x{:X}", entry.attributes);
            row[kernel_handles::OBJECT] = format!("0x{:016X}", entry.object);
            row
        })
        .collect()
}

pub(super) fn ndis_block_kind_from_label(label: &str) -> Option<u32> {
    let normalized = label.trim().to_ascii_lowercase();
    if normalized.contains("filter") {
        Some(opensysview_proto::ndis_block_kind::FILTER)
    } else if normalized.contains("miniport") {
        Some(opensysview_proto::ndis_block_kind::MINIPORT)
    } else if normalized.contains("protocol") {
        Some(opensysview_proto::ndis_block_kind::PROTOCOL)
    } else {
        None
    }
}

pub(super) fn ndis_property_set(fields: &mut Vec<(String, String)>, key: &str, value: String) {
    if let Some(entry) = fields.iter_mut().find(|(existing, _)| existing == key) {
        entry.1 = value;
    } else {
        fields.push((key.to_owned(), value));
    }
}

pub(super) const VERSION_INFO_CACHE_LIMIT: usize = 1024;

/// 表/属性刷新会在同一批次内反复查询相同驱动路径；先在进程内缓存命中，
/// 避免每次 `file_version_info` 都执行 `fs::metadata`/`canonicalize`。
pub(super) fn cached_file_version_info(path: &str) -> VersionInfo {
    if path.trim().is_empty() {
        return VersionInfo::default();
    }
    static CACHE: LazyLock<Mutex<HashMap<String, VersionInfo>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let key = path.to_ascii_lowercase();
    if let Some(info) = CACHE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .get(&key)
        .cloned()
    {
        return info;
    }
    let info = file_version_info(path);
    let mut guard = CACHE.lock().unwrap_or_else(|error| error.into_inner());
    if guard.len() >= VERSION_INFO_CACHE_LIMIT {
        guard.clear();
    }
    guard.insert(key, info.clone());
    info
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_ndis_properties(
    block_type: &str,
    block_address: &str,
    next_block: &str,
    related_block_object: &str,
    driver_path: &str,
    status: &str,
    interface_index: &str,
    name: &str,
    driver_fields: Vec<(String, String)>,
    lookup: impl Fn(&str) -> VersionInfo,
) -> Vec<(String, String)> {
    let raw_path = driver_path.trim();
    let normalized_path = if raw_path.is_empty() || raw_path == "-" {
        String::new()
    } else {
        module_dos_path(raw_path)
    };
    let result_path = if normalized_path.is_empty() {
        raw_path.to_owned()
    } else {
        normalized_path.clone()
    };
    let mut fields: Vec<(String, String)> = vec![
        ("类型".into(), block_type.trim().to_owned()),
        ("Block 地址".into(), block_address.trim().to_owned()),
        ("下一个 Block".into(), next_block.trim().to_owned()),
        ("关联 Block/对象".into(), related_block_object.trim().to_owned()),
        ("驱动路径".into(), result_path),
        ("状态".into(), status.trim().to_owned()),
        ("接口索引".into(), interface_index.trim().to_owned()),
        ("名称".into(), name.trim().to_owned()),
    ];
    for (key, value) in driver_fields {
        ndis_property_set(&mut fields, &key, value);
    }
    if !normalized_path.is_empty() {
        let info = lookup(&normalized_path);
        let company = info.company.trim();
        if !company.is_empty() {
            ndis_property_set(&mut fields, "公司", company.to_owned());
        }
        let description = info.description.trim();
        if !description.is_empty() {
            ndis_property_set(&mut fields, "描述", description.to_owned());
        }
    }
    fields
}

pub(super) fn normalize_module_path_column(rows: &mut [Vec<String>], path_col: usize) {
    let mut path_cache: HashMap<String, String> = HashMap::new();
    for row in rows.iter_mut() {
        let Some(cell) = row.get_mut(path_col) else {
            continue;
        };
        let raw = cell.trim();
        if raw.is_empty() || raw == "-" {
            continue;
        }
        let dos_path = if let Some(cached) = path_cache.get(raw) {
            cached.clone()
        } else {
            let value = module_dos_path(raw);
            path_cache.insert(raw.to_owned(), value.clone());
            value
        };
        if !dos_path.is_empty() {
            *cell = dos_path;
        }
    }
}

pub(super) fn enrich_hotkey_rows(rows: &mut [Vec<String>]) {
    enrich_hotkey_rows_with(
        rows,
        cached_file_version_info,
        crate::windows::system::gui::window_title_and_class,
    );
}

pub(super) fn enrich_hotkey_rows_with(
    rows: &mut [Vec<String>],
    lookup: impl Fn(&str) -> VersionInfo,
    window_fields: impl Fn(u64) -> (String, String),
) {
    let device_map = crate::windows::process::process_details::dos_device_map();
    let mut path_cache: HashMap<String, String> = HashMap::new();
    let mut version_cache: HashMap<String, VersionInfo> = HashMap::new();
    use crate::domain::kernel_columns::hotkeys;
    for row in rows.iter_mut() {
        if row.len() < hotkeys::HEADERS.len() {
            continue;
        }
        let raw_path = row[hotkeys::PATH].trim();
        if !raw_path.is_empty() && raw_path != "-" {
            let path = if let Some(cached) = path_cache.get(raw_path) {
                cached.clone()
            } else {
                let mut normalized = module_dos_path(raw_path);
                if normalized.starts_with(r"\Device\") {
                    normalized = crate::windows::process::process_details::nt_to_dos_path(
                        &normalized,
                        device_map.as_slice(),
                    );
                }
                path_cache.insert(raw_path.to_owned(), normalized.clone());
                normalized
            };
            if !path.is_empty() {
                row[hotkeys::PATH] = path;
            }
            let lookup_key = row[hotkeys::PATH].to_ascii_lowercase();
            let info = version_cache
                .entry(lookup_key)
                .or_insert_with(|| lookup(&row[hotkeys::PATH]));
            let description = info.description.trim();
            if !description.is_empty()
                && (row[hotkeys::DESCRIPTION].trim().is_empty()
                    || row[hotkeys::DESCRIPTION].trim() == "-")
            {
                row[hotkeys::DESCRIPTION] = description.to_owned();
            }
        }
        let handle_text = row[hotkeys::HANDLE].trim();
        let handle = handle_text
            .strip_prefix("0x")
            .or_else(|| handle_text.strip_prefix("0X"))
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .filter(|value| *value != 0);
        if let Some(hwnd) = handle {
            let (title, class) = window_fields(hwnd);
            if !title.is_empty()
                && (row[hotkeys::TITLE].trim().is_empty()
                    || row[hotkeys::TITLE].trim() == "-")
            {
                row[hotkeys::TITLE] = title;
            }
            if !class.is_empty()
                && (row[hotkeys::CLASS].trim().is_empty()
                    || row[hotkeys::CLASS].trim() == "-")
            {
                row[hotkeys::CLASS] = class;
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct GuiEnrichLayout {
    pub(super) module_col: usize,
    pub(super) function_col: usize,
    pub(super) pid_col: usize,
    pub(super) process_col: Option<usize>,
    pub(super) path_col: Option<usize>,
}

pub(super) fn enrich_gui_handle_rows(rows: &mut [Vec<String>]) {
    let process_names: HashMap<u32, String> =
        crate::windows::process::process::snapshot_processes()
            .map(|items| items.into_iter().map(|(pid, _, name)| (pid, name)).collect())
            .unwrap_or_default();
    enrich_gui_handle_rows_with(rows, |pid| process_names.get(&pid).cloned().unwrap_or_default());
}

pub(super) fn enrich_gui_handle_rows_with(
    rows: &mut [Vec<String>],
    process_lookup: impl Fn(u32) -> String,
) {
    use crate::domain::kernel_columns::gui_handles;
    let mut process_cache: HashMap<u32, String> = HashMap::new();
    for row in rows.iter_mut() {
        if row.len() < gui_handles::HEADERS.len() {
            continue;
        }
        let pid = row[gui_handles::PID]
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|pid| *pid != 0)
            .unwrap_or(0);
        let process_cell = row[gui_handles::PROCESS].trim();
        if pid != 0 && (process_cell.is_empty() || process_cell == "-") {
            let name = process_cache
                .entry(pid)
                .or_insert_with(|| process_lookup(pid))
                .clone();
            if !name.is_empty() {
                row[gui_handles::PROCESS] = name;
            }
        }
    }
}

pub(super) fn enrich_gui_rows(rows: &mut [Vec<String>], layout: GuiEnrichLayout) {
    let process_names: HashMap<u32, String> =
        crate::windows::process::process::snapshot_processes()
            .map(|items| items.into_iter().map(|(pid, _, name)| (pid, name)).collect())
            .unwrap_or_default();
    let device_map = crate::windows::process::process_details::dos_device_map();
    enrich_gui_rows_with(
        rows,
        layout,
        device_map.as_slice(),
        |pid| {
            let name = process_names.get(&pid).cloned().unwrap_or_default();
            let path = crate::windows::system::gui::process_path(pid);
            let path = if path == "-" { String::new() } else { path };
            (name, path)
        },
        |pid, address| {
            if pid == 0 || address == 0 || address >= 0xFFFF_8000_0000_0000 {
                return String::new();
            }
            crate::windows::process::process_details::module_containing_address(pid, address)
                .map(|(_, path, _, _)| path)
                .unwrap_or_default()
        },
    );
}

pub(super) fn cached_gui_path(
    raw_path: &str,
    device_map: &[(String, String)],
    cache: &mut HashMap<String, String>,
) -> String {
    if let Some(cached) = cache.get(raw_path) {
        return cached.clone();
    }
    let mut normalized = module_dos_path(raw_path);
    if normalized.starts_with(r"\Device\") {
        normalized = crate::windows::process::process_details::nt_to_dos_path(
            &normalized,
            device_map,
        );
    }
    cache.insert(raw_path.to_owned(), normalized.clone());
    normalized
}

pub(super) fn enrich_gui_rows_with(
    rows: &mut [Vec<String>],
    layout: GuiEnrichLayout,
    device_map: &[(String, String)],
    process_lookup: impl Fn(u32) -> (String, String),
    module_lookup: impl Fn(u32, u64) -> String,
) {
    let max_col = layout
        .module_col
        .max(layout.function_col)
        .max(layout.pid_col)
        .max(layout.process_col.map_or(0, |col| col + 1))
        .max(layout.path_col.map_or(0, |col| col + 1));
    let mut path_cache: HashMap<String, String> = HashMap::new();
    let mut process_cache: HashMap<u32, (String, String)> = HashMap::new();
    let mut module_path_cache: HashMap<(u32, u64), Option<String>> = HashMap::new();
    for row in rows.iter_mut() {
        if row.len() < max_col {
            continue;
        }
        let pid = row[layout.pid_col]
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|pid| *pid != 0)
            .unwrap_or(0);
        if let Some(path_col) = layout.path_col {
            let raw_path = row[path_col].trim();
            let mut path = if raw_path.is_empty() || raw_path == "-" {
                String::new()
            } else {
                cached_gui_path(raw_path, device_map, &mut path_cache)
            };
            if path.is_empty() && pid != 0 {
                let process_path = process_cache
                    .entry(pid)
                    .or_insert_with(|| process_lookup(pid))
                    .1
                    .clone();
                if !process_path.is_empty() && process_path != "-" {
                    path = cached_gui_path(process_path.trim(), device_map, &mut path_cache);
                }
            }
            row[path_col] = if path.is_empty() { "-".to_owned() } else { path };
        }
        let module_cell = row[layout.module_col].trim();
        if module_cell.is_empty() || module_cell == "-" {
            let address = crate::domain::common::parse_hex_u64(row[layout.function_col].trim())
                .unwrap_or(0);
            if pid != 0 && address != 0 {
                let module_path = module_path_cache
                    .entry((pid, address))
                    .or_insert_with(|| {
                        let raw = module_lookup(pid, address);
                        (!raw.is_empty()).then(|| module_dos_path(&raw))
                    })
                    .clone();
                if let Some(module_path) = module_path {
                    row[layout.module_col] = module_path;
                }
            }
        }
        if let Some(process_col) = layout.process_col {
            let process_cell = row[process_col].trim();
            if (process_cell.is_empty() || process_cell == "-") && pid != 0 {
                let name = process_cache
                    .entry(pid)
                    .or_insert_with(|| process_lookup(pid))
                    .0
                    .clone();
                if !name.is_empty() {
                    row[process_col] = name;
                }
            }
        }
    }
}

pub(super) fn enrich_table_rows(
    rows: &mut [Vec<String>],
    path_col: usize,
    company_col: usize,
    desc_col: usize,
) {
    enrich_table_rows_with(
        rows,
        path_col,
        company_col,
        desc_col,
        cached_file_version_info,
    );
}

pub(super) fn enrich_table_rows_with(
    rows: &mut [Vec<String>],
    path_col: usize,
    company_col: usize,
    desc_col: usize,
    lookup: impl Fn(&str) -> VersionInfo,
) {
    let mut path_cache: HashMap<String, String> = HashMap::new();
    let mut version_cache: HashMap<String, VersionInfo> = HashMap::new();
    for row in rows.iter_mut() {
        if row.len() <= path_col.max(company_col).max(desc_col) {
            continue;
        }
        let raw_path = row[path_col].trim();
        if raw_path.is_empty() || raw_path == "-" {
            continue;
        }
        let dos_path = if let Some(cached) = path_cache.get(raw_path) {
            cached.clone()
        } else {
            let value = module_dos_path(raw_path);
            path_cache.insert(raw_path.to_owned(), value.clone());
            value
        };
        let version_key = dos_path.to_ascii_lowercase();
        let info = version_cache
            .entry(version_key)
            .or_insert_with(|| lookup(&dos_path));
        if !dos_path.is_empty() {
            row[path_col] = dos_path;
        }
        let company = info.company.trim();
        if !company.is_empty()
            && (row[company_col].trim().is_empty() || row[company_col].trim() == "-")
        {
            row[company_col] = company.to_owned();
        }
        let description = info.description.trim();
        if !description.is_empty() {
            let current = row[desc_col].trim();
            if current.is_empty() || current == "-" {
                row[desc_col] = description.to_owned();
            } else if (current.starts_with("instances=") || current.starts_with('!'))
                && !current.contains(description)
            {
                row[desc_col] = format!("{current}; {description}");
            }
        }
    }
}

pub(crate) fn thread_ethread_rows(
    details: &opensysview_proto::ThreadDetailsResponse,
) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    use crate::windows::kernel::offsets::manifest as offset_manifest;
    let offset_for = |slot_id: u32| {
        crate::windows::kernel::offsets::validated_bound_slot_offset(
            opensysview_proto::offset_module::NTOSKRNL,
            slot_id,
        )
    };
    let mut push = |name: &str, value: String, comment: &str, offset: Option<u32>| {
        rows.push(vec![
            offset
                .map(|value| format!("0x{value:X}"))
                .unwrap_or_else(|| "-".to_owned()),
            name.to_owned(),
            value,
            comment.to_owned(),
        ]);
    };
    push("ThreadObject", format!("0x{:016X}", details.thread_object), "", None);
    push("ProcessObject", format!("0x{:016X}", details.process_object), "", None);
    push("Cid.UniqueProcess", details.pid.to_string(), "", None);
    push("Cid.UniqueThread", details.tid.to_string(), "", None);
    push("CreateTime", format!("0x{:016X}", details.create_time), "", None);
    push("Teb", format!("0x{:016X}", details.teb), "", None);
    push(
        "StartAddress",
        if details.start_address == 0 { "-".to_owned() } else { format!("0x{:016X}", details.start_address) },
        "",
        offset_for(offset_manifest::ETHREAD_START_ADDRESS_SLOT),
    );
    push(
        "Win32StartAddress",
        if details.win32_start_address == 0 { "-".to_owned() } else { format!("0x{:016X}", details.win32_start_address) },
        "",
        None,
    );
    push("Priority", details.priority.to_string(), "", None);
    push("FreezeCount", details.freeze_count.to_string(), "", None);
    push("SuspendCount", details.suspend_count.to_string(), "", None);
    push("State", details.state.to_string(), "", offset_for(offset_manifest::ETHREAD_TCB_STATE_SLOT));
    push("WaitReason", details.wait_reason.to_string(), "", offset_for(offset_manifest::ETHREAD_TCB_WAIT_REASON_SLOT));
    push(
        "CrossThreadFlags",
        if details.flags == 0 {
            "0x00000000".to_owned()
        } else {
            format!("0x{:08X}", details.flags)
        },
        "",
        offset_for(offset_manifest::ETHREAD_CROSS_THREAD_FLAGS_SLOT),
    );
    push(
        "ContextSwitches",
        details.context_switches.to_string(),
        "",
        offset_for(offset_manifest::ETHREAD_CONTEXT_SWITCHES_SLOT),
    );
    push(
        "KernelTime",
        details.kernel_time.to_string(),
        "",
        offset_for(offset_manifest::ETHREAD_KERNEL_TIME_SLOT),
    );
    push(
        "UserTime",
        details.user_time.to_string(),
        "",
        offset_for(offset_manifest::ETHREAD_USER_TIME_SLOT),
    );
    let detail_flags = details.detail_flags;
    let irp_list_count = if detail_flags & opensysview_proto::thread_flags::IRP_LIST != 0 {
        details.irp_list_count.to_string()
    } else {
        "-".to_owned()
    };
    let irp_list_comment =
        if detail_flags & opensysview_proto::thread_flags::IRP_LIST_TRUNCATED != 0 {
            "truncated"
        } else {
            ""
        };
    push(
        "IrpListCount",
        irp_list_count,
        irp_list_comment,
        offset_for(offset_manifest::ETHREAD_IRP_LIST_SLOT),
    );
    push(
        "TopLevelIrp",
        if detail_flags & opensysview_proto::thread_flags::TOP_LEVEL_IRP != 0 {
            format!("0x{:016X}", details.top_level_irp)
        } else {
            "-".to_owned()
        },
        "",
        offset_for(offset_manifest::ETHREAD_TOP_LEVEL_IRP_SLOT),
    );
    let irp_entries = (details.irp_list_entries as usize).min(details.irp_list.len());
    for index in 0..irp_entries {
        let name = format!("IrpList[{index}]");
        push(
            &name,
            format!("0x{:016X}", details.irp_list[index]),
            "",
            offset_for(offset_manifest::IRP_THREAD_LIST_ENTRY_SLOT),
        );
    }
    let has_impersonation =
        detail_flags & opensysview_proto::thread_flags::IMPERSONATION_DATA != 0;
    let impersonation_token = details.impersonation_data & !0x7u64;
    let impersonation_level = (details.impersonation_data & 0x3) as u8;
    let impersonation_effective_only = details.impersonation_data & 0x4 != 0;
    push(
        "ClientSecurity.ImpersonationData",
        if has_impersonation {
            format!("0x{:016X}", details.impersonation_data)
        } else {
            "-".to_owned()
        },
        "",
        offset_for(offset_manifest::ETHREAD_IMPERSONATION_DATA_SLOT),
    );
    push(
        "ClientSecurity.ImpersonationToken",
        if has_impersonation && impersonation_token != 0 {
            format!("0x{impersonation_token:016X}")
        } else {
            "-".to_owned()
        },
        "",
        offset_for(offset_manifest::ETHREAD_IMPERSONATION_DATA_SLOT),
    );
    push(
        "ClientSecurity.ImpersonationLevel",
        if has_impersonation {
            match impersonation_level {
                0 => "Anonymous (0)",
                1 => "Identification (1)",
                2 => "Impersonation (2)",
                _ => "Delegation (3)",
            }
            .to_owned()
        } else {
            "-".to_owned()
        },
        "",
        offset_for(offset_manifest::ETHREAD_IMPERSONATION_DATA_SLOT),
    );
    push(
        "ClientSecurity.EffectiveOnly",
        if has_impersonation {
            impersonation_effective_only.to_string()
        } else {
            "-".to_owned()
        },
        "",
        offset_for(offset_manifest::ETHREAD_IMPERSONATION_DATA_SLOT),
    );
    let extended = detail_flags & opensysview_proto::thread_flags::EXTENDED_FIELDS != 0;
    let address_row = |value: u64| {
        if extended && value != 0 {
            format!("0x{value:016X}")
        } else {
            "-".to_owned()
        }
    };
    let value_row = |value: u32| {
        if extended {
            value.to_string()
        } else {
            "-".to_owned()
        }
    };
    push(
        "Tcb.StackBase",
        address_row(details.stack_base),
        "",
        offset_for(offset_manifest::ETHREAD_STACK_BASE_SLOT),
    );
    push(
        "Tcb.StackLimit",
        address_row(details.stack_limit),
        "",
        offset_for(offset_manifest::ETHREAD_STACK_LIMIT_SLOT),
    );
    push(
        "Tcb.KernelStack",
        address_row(details.kernel_stack),
        "",
        offset_for(offset_manifest::ETHREAD_KERNEL_STACK_SLOT),
    );
    push(
        "Tcb.TrapFrame",
        address_row(details.trap_frame),
        "",
        offset_for(offset_manifest::ETHREAD_TRAP_FRAME_SLOT),
    );
    push(
        "Tcb.Win32Thread",
        address_row(details.win32_thread),
        "",
        offset_for(offset_manifest::ETHREAD_WIN32_THREAD_SLOT),
    );
    push(
        "UserFsBase",
        address_row(details.user_fs_base),
        "",
        offset_for(offset_manifest::ETHREAD_USER_FS_BASE_SLOT),
    );
    push(
        "UserGsBase",
        address_row(details.user_gs_base),
        "",
        offset_for(offset_manifest::ETHREAD_USER_GS_BASE_SLOT),
    );
    push(
        "DeviceToVerify",
        address_row(details.device_to_verify),
        "",
        offset_for(offset_manifest::ETHREAD_DEVICE_TO_VERIFY_SLOT),
    );
    push(
        "Tcb.WaitTime",
        value_row(details.wait_time),
        "",
        offset_for(offset_manifest::ETHREAD_WAIT_TIME_SLOT),
    );
    push(
        "Tcb.PreviousMode",
        value_row(details.previous_mode),
        "",
        offset_for(offset_manifest::ETHREAD_PREVIOUS_MODE_SLOT),
    );
    push(
        "Tcb.BasePriority",
        value_row(details.base_priority),
        "",
        offset_for(offset_manifest::ETHREAD_BASE_PRIORITY_SLOT),
    );
    push(
        "Tcb.WaitIrql",
        value_row(details.wait_irql),
        "",
        offset_for(offset_manifest::ETHREAD_WAIT_IRQL_SLOT),
    );
    push(
        "Tcb.WaitMode",
        value_row(details.wait_mode),
        "",
        offset_for(offset_manifest::ETHREAD_WAIT_MODE_SLOT),
    );
    push(
        "Tcb.ApcStateIndex",
        value_row(details.apc_state_index),
        "",
        offset_for(offset_manifest::ETHREAD_APC_STATE_INDEX_SLOT),
    );
    push(
        "Tcb.WaitBlockCount",
        value_row(details.wait_block_count),
        "",
        offset_for(offset_manifest::ETHREAD_WAIT_BLOCK_COUNT_SLOT),
    );
    push(
        "Tcb.IdealProcessor",
        value_row(details.ideal_processor),
        "",
        offset_for(offset_manifest::ETHREAD_IDEAL_PROCESSOR_SLOT),
    );
    push(
        "Tcb.QueuePriority",
        value_row(details.queue_priority),
        "",
        offset_for(offset_manifest::ETHREAD_QUEUE_PRIORITY_SLOT),
    );
    push(
        "Tcb.SystemCallNumber",
        value_row(details.system_call_number),
        "",
        offset_for(offset_manifest::ETHREAD_SYSTEM_CALL_NUMBER_SLOT),
    );
    push(
        "Tcb.ReadyTime",
        value_row(details.ready_time),
        "",
        offset_for(offset_manifest::ETHREAD_READY_TIME_SLOT),
    );
    push(
        "SameThreadPassiveFlags",
        if extended {
            format!("0x{:08X}", details.same_thread_passive_flags)
        } else {
            "-".to_owned()
        },
        "",
        offset_for(offset_manifest::ETHREAD_SAME_THREAD_PASSIVE_FLAGS_SLOT),
    );
    push(
        "SameThreadApcFlags",
        if extended {
            format!("0x{:08X}", details.same_thread_apc_flags)
        } else {
            "-".to_owned()
        },
        "",
        offset_for(offset_manifest::ETHREAD_SAME_THREAD_APC_FLAGS_SLOT),
    );
    let thread_name = if extended && details.thread_name_len != 0 {
        let units = (details.thread_name_len as usize).min(details.thread_name.len());
        String::from_utf16_lossy(&details.thread_name[..units])
    } else {
        "-".to_owned()
    };
    push("ThreadName", thread_name, "", offset_for(offset_manifest::ETHREAD_THREAD_NAME_SLOT));
    push(
        "SystemThread",
        (details.system_thread != 0).to_string(),
        "",
        None,
    );
    push(
        "Terminating",
        (details.terminating != 0).to_string(),
        "",
        None,
    );
    push(
        "ExitStatus",
        format!("0x{:08X}", details.exit_status as u32),
        "",
        None,
    );
    rows
}

