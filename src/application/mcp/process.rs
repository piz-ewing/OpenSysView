//! 进程、线程、模块与进程属性操作的 headless 适配。

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{
    detail_table_page, page_bounds, parse_address, validate_name, validate_pid,
};
use crate::domain::process::ProcessNode;
use crate::domain::process_details::{ProcessDetails, ProcessDetailsScope};
use crate::domain::signature;
use crate::services::background::CancelToken;

fn node_value(node: &ProcessNode, include_command_line: bool) -> Value {
    let mut value = json!({
        "name": node.name,
        "pid": node.pid,
        "ppid": node.ppid,
        "path": node.path,
        "user": node.user,
        "session": node.session,
        "integrity": node.il,
        "cpu": node.cpu,
        "memory": node.mem,
        "start_time": node.start_time,
        "description": node.description,
        "company": node.company,
        "suspended": node.suspended,
        "is_wow64": node.is_wow64,
        "create_time": node.create_time,
    });
    if include_command_line {
        value["command_line"] = Value::String(node.command_line.clone());
    }
    value
}

fn flatten_nodes<'a>(nodes: &'a [ProcessNode], out: &mut Vec<&'a ProcessNode>) {
    for node in nodes {
        out.push(node);
        flatten_nodes(&node.children, out);
    }
}

fn push_tree_node(
    node: &ProcessNode,
    remaining: &mut usize,
    truncated: &mut bool,
    include_command_line: bool,
    out: &mut Vec<Value>,
) {
    if *remaining == 0 {
        *truncated = true;
        return;
    }
    *remaining -= 1;
    let mut value = node_value(node, include_command_line);
    let mut children = Vec::new();
    for child in &node.children {
        if *remaining == 0 {
            *truncated = true;
            break;
        }
        push_tree_node(
            child,
            remaining,
            truncated,
            include_command_line,
            &mut children,
        );
    }
    value["children"] = Value::Array(children);
    out.push(value);
}

fn collect_processes() -> Result<Vec<ProcessNode>, ToolError> {
    let cancel = AtomicBool::new(false);
    let sample = crate::windows::process::process::Collector::default()
        .collect_with_cancel(false, &cancel)
        .map_err(|error| ToolError::from_io("collect processes", error))?;
    Ok(sample.processes)
}

pub fn process_list(
    filter: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
    include_command_line: bool,
) -> Result<Value, ToolError> {
    let nodes = collect_processes()?;
    let filter = filter.unwrap_or("").trim().to_ascii_lowercase();
    let mut flat = Vec::new();
    flatten_nodes(&nodes, &mut flat);
    if !filter.is_empty() {
        flat.retain(|node| {
            node.name.to_ascii_lowercase().contains(&filter)
                || node.pid.to_ascii_lowercase().contains(&filter)
                || node.path.to_ascii_lowercase().contains(&filter)
                || (include_command_line
                    && node.command_line.to_ascii_lowercase().contains(&filter))
        });
    }
    let total = flat.len();
    let (offset, limit) = page_bounds(offset, limit);
    let items: Vec<Value> = flat
        .iter()
        .skip(offset)
        .take(limit)
        .map(|node| node_value(node, include_command_line))
        .collect();
    Ok(json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "processes": items,
    }))
}

pub fn process_signature_verify(pids: &[u32]) -> Result<Value, ToolError> {
    if pids.len() > 1024 {
        return Err(ToolError::invalid("too many process IDs (max 1024)"));
    }
    let nodes = collect_processes()?;
    let mut flat = Vec::new();
    flatten_nodes(&nodes, &mut flat);
    let selected = if pids.is_empty() {
        flat
    } else {
        for pid in pids {
            if !flat
                .iter()
                .any(|node| node.pid.parse::<u32>().ok() == Some(*pid))
            {
                return Err(ToolError::invalid(format!("process not found: {pid}")));
            }
        }
        flat.into_iter()
            .filter(|node| {
                node.pid
                    .parse::<u32>()
                    .ok()
                    .is_some_and(|pid| pids.contains(&pid))
            })
            .collect()
    };
    let paths: Vec<String> = selected
        .iter()
        .map(|node| node.path.trim())
        .filter(|path| !path.is_empty() && *path != "-")
        .map(str::to_owned)
        .collect();
    let results: std::collections::HashMap<String, signature::SignatureResult> =
        crate::services::signature::verify_signatures(&paths, None, None)
            .into_iter()
            .map(|item| (signature::normalize_signature_path(&item.path), item.result))
            .collect();
    let items: Vec<Value> = selected
        .iter()
        .map(|node| {
            let path = node.path.trim();
            let normalized = signature::normalize_signature_path(path);
            let result = results.get(&normalized).cloned().unwrap_or_else(|| {
                signature::SignatureResult::inaccessible("process path unavailable")
            });
            json!({
                "name": node.name,
                "pid": node.pid,
                "path": path,
                "status": result.status.code(),
                "signer": result.signer,
                "error": result.error,
            })
        })
        .collect();
    Ok(json!({ "total": items.len(), "items": items }))
}

pub fn process_tree(limit: Option<u64>, include_command_line: bool) -> Result<Value, ToolError> {
    let nodes = collect_processes()?;
    let node_limit = limit.unwrap_or(2000).clamp(1, 5000) as usize;
    let mut remaining = node_limit;
    let mut truncated = false;
    let mut tree = Vec::new();
    for node in &nodes {
        if remaining == 0 {
            truncated = true;
            break;
        }
        push_tree_node(
            node,
            &mut remaining,
            &mut truncated,
            include_command_line,
            &mut tree,
        );
    }
    Ok(json!({
        "tree": tree,
        "limit": node_limit,
        "returned": node_limit - remaining,
        "truncated": truncated,
    }))
}

fn parse_scope(name: &str) -> Result<ProcessDetailsScope, ToolError> {
    Ok(match name.trim().to_ascii_uppercase().as_str() {
        "ALL" => ProcessDetailsScope::ALL,
        "BASIC" => ProcessDetailsScope::BASIC,
        "MODULES" => ProcessDetailsScope::MODULES,
        "THREADS" => ProcessDetailsScope::THREADS,
        "SECURITY" => ProcessDetailsScope::SECURITY,
        "ENV" => ProcessDetailsScope::ENV,
        "WINDOWS" => ProcessDetailsScope::WINDOWS,
        "KCB" => ProcessDetailsScope::KCB,
        "PEB" => ProcessDetailsScope::PEB,
        "PROTECTION" => ProcessDetailsScope::PROTECTION,
        "NETWORK" => ProcessDetailsScope::NETWORK,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown scope: {other}; expected ALL/BASIC/MODULES/THREADS/SECURITY/ENV/WINDOWS/KCB/PEB/PROTECTION/NETWORK"
            )));
        }
    })
}

fn details_base(details: &ProcessDetails) -> Value {
    json!({
        "pid": details.pid,
        "name": details.name,
        "path": details.path,
        "command_line": details.command_line,
        "current_dir": details.current_dir,
        "file_version": details.file_version,
        "product_version": details.product_version,
        "company": details.company,
        "description": details.description,
        "start_time": details.start_time,
        "parent": details.parent_display,
        "image_bits": details.image_bits,
        "compile_time": details.compile_time,
        "service": details.service,
        "user": details.security_user,
        "sid": details.security_sid,
        "session": details.security_session,
        "integrity": details.security_integrity,
        "app_container": details.security_app_container,
        "elevation_type": details.security_elevation_type,
        "linked_token": details.security_linked_token,
        "protection": details.process_protection,
        "base_loaded": details.base_loaded,
    })
}

pub fn process_details(
    pid: u32,
    scopes: Option<&[String]>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let mut scope = ProcessDetailsScope::ALL;
    if let Some(list) = scopes
        && !list.is_empty()
    {
        scope = ProcessDetailsScope::default();
        for name in list {
            scope |= parse_scope(name)?;
        }
    }
    let details = crate::windows::process::process_details::query_scoped(pid, scope)?;
    let mut tables = Map::new();
    let mut add = |name: &str, table: &crate::domain::process_details::DetailTable| {
        if !table.rows.is_empty() || !table.columns.is_empty() {
            tables.insert(name.to_owned(), detail_table_page(table, offset, limit));
        }
    };
    if scope.intersects(ProcessDetailsScope::BASIC) {
        add("basic", &details.basic);
        add("groups", &details.groups);
        add("privileges", &details.privileges);
        add("claims", &details.claims);
        add("eprocess", &details.eprocess);
    }
    if scope.intersects(ProcessDetailsScope::SECURITY) {
        add("groups", &details.groups);
        add("privileges", &details.privileges);
        add("claims", &details.claims);
    }
    if scope.contains(ProcessDetailsScope::MODULES) {
        add("modules", &details.modules);
    }
    if scope.contains(ProcessDetailsScope::THREADS) {
        add("threads", &details.threads);
    }
    if scope.contains(ProcessDetailsScope::ENV) {
        add("env", &details.env);
    }
    if scope.contains(ProcessDetailsScope::WINDOWS) {
        add("windows", &details.windows);
    }
    if scope.contains(ProcessDetailsScope::KCB) {
        add("kcb", &details.kcb);
    }
    if scope.contains(ProcessDetailsScope::PEB) {
        add("peb", &details.peb);
    }
    if scope.contains(ProcessDetailsScope::NETWORK) {
        add("network", &details.network);
    }
    let mut value = details_base(&details);
    value["tables"] = Value::Object(tables);
    Ok(value)
}

pub fn process_handles(
    pid: u32,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let (table, _) = crate::windows::process::process_details::query_handles(pid);
    Ok(detail_table_page(&table, offset, limit))
}

pub fn process_memory_regions(
    pid: u32,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let cancel = crate::services::background::CancelToken::new();
    let (table, _) =
        crate::windows::process::process_details::query_memory_cancellable_result(
            pid,
            Some(&cancel),
        )
        .map_err(ToolError::from)?;
    Ok(detail_table_page(&table, offset, limit))
}

pub fn process_vad(
    pid: u32,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let table = crate::windows::process::process_details::query_process_vad_table(pid)
        .map_err(ToolError::from)?;
    Ok(detail_table_page(&table, offset, limit))
}

pub fn process_terminate(pid: u32) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    crate::windows::process::process_ops::terminate_process(pid)
        .map_err(|error| ToolError::from_io("terminate process", error))?;
    Ok(json!({ "pid": pid, "terminated": true }))
}

pub fn process_restart(pid: u32) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    crate::windows::process::process_ops::restart_process(pid)
        .map_err(|error| ToolError::from_io("restart process", error))?;
    Ok(json!({ "pid": pid, "restarted": true }))
}

pub fn process_suspend(pid: u32) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let count = crate::windows::process::process_ops::suspend_process(pid)
        .map_err(|error| ToolError::from_io("suspend process", error))?;
    Ok(json!({ "pid": pid, "threads": count }))
}

pub fn process_resume(pid: u32) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let count = crate::windows::process::process_ops::resume_process(pid)
        .map_err(|error| ToolError::from_io("resume process", error))?;
    Ok(json!({ "pid": pid, "threads": count }))
}

pub fn thread_suspend(tid: u32) -> Result<Value, ToolError> {
    if tid == 0 {
        return Err(ToolError::invalid("tid must be positive"));
    }
    crate::windows::process::process_ops::suspend_thread(tid)
        .map_err(|error| ToolError::from_io("suspend thread", error))?;
    Ok(json!({ "tid": tid, "suspended": true }))
}

pub fn thread_resume(tid: u32) -> Result<Value, ToolError> {
    if tid == 0 {
        return Err(ToolError::invalid("tid must be positive"));
    }
    crate::windows::process::process_ops::resume_thread(tid)
        .map_err(|error| ToolError::from_io("resume thread", error))?;
    Ok(json!({ "tid": tid, "resumed": true }))
}

pub fn thread_terminate(tid: u32) -> Result<Value, ToolError> {
    if tid == 0 {
        return Err(ToolError::invalid("tid must be positive"));
    }
    crate::windows::process::process_ops::terminate_thread(tid)
        .map_err(|error| ToolError::from_io("terminate thread", error))?;
    Ok(json!({ "tid": tid, "terminated": true }))
}

pub fn process_privilege_set(pid: u32, name: &str, action: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let name = validate_name(name, "name")?;
    let action = match action.trim().to_ascii_lowercase().as_str() {
        "enable" => crate::windows::process::process_details::PrivilegeAction::Enable,
        "disable" => crate::windows::process::process_details::PrivilegeAction::Disable,
        "remove" => crate::windows::process::process_details::PrivilegeAction::Remove,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown privilege action: {other}; expected enable/disable/remove"
            )));
        }
    };
    crate::windows::process::process_details::adjust_process_privilege(pid, &name, action)
        .map_err(|error| ToolError::from_io("adjust process privilege", error))?;
    Ok(json!({ "pid": pid, "privilege": name, "action": action_str(action) }))
}

fn action_str(action: crate::windows::process::process_details::PrivilegeAction) -> &'static str {
    match action {
        crate::windows::process::process_details::PrivilegeAction::Enable => "enable",
        crate::windows::process::process_details::PrivilegeAction::Disable => "disable",
        crate::windows::process::process_details::PrivilegeAction::Remove => "remove",
    }
}

pub fn process_env_set(
    pid: u32,
    original_name: Option<&str>,
    new_name: Option<&str>,
    new_value: Option<&str>,
) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    crate::windows::process::process_details::edit_process_environment(
        pid,
        original_name,
        new_name,
        new_value,
    )?;
    Ok(json!({ "pid": pid, "updated": true }))
}

pub fn process_set_integrity(pid: u32, rid: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let rid = parse_integrity(&rid.to_ascii_lowercase())?;
    crate::windows::process::process_details::set_process_integrity(pid, rid)
        .map_err(|error| ToolError::from_io("set process integrity", error))?;
    Ok(json!({ "pid": pid, "rid": rid }))
}

fn parse_integrity(value: &str) -> Result<u32, ToolError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(ToolError::invalid("rid is empty"));
    }
    match value.to_ascii_lowercase().as_str() {
        "untrusted" => Ok(0x0),
        "low" => Ok(0x1000),
        "medium" => Ok(0x2000),
        "medium_plus" | "mediumplus" => Ok(0x2100),
        "high" => Ok(0x3000),
        "system" => Ok(0x4000),
        "protected" => Ok(0x5000),
        other => {
            crate::domain::common::parse_u64_auto(other)
                .and_then(|parsed| u32::try_from(parsed).ok())
                .ok_or_else(|| {
                    ToolError::invalid(format!(
                        "unknown integrity level: {value}; expected untrusted/low/medium/medium_plus/high/system/protected or numeric RID"
                    ))
                })
        }
    }
}

pub fn process_module_unload(pid: u32, base: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let base = parse_address(base, "base")?;
    crate::windows::process::process_ops::unload_module(pid, base)
        .map_err(|error| ToolError::from_io("unload module", error))?;
    Ok(json!({ "pid": pid, "base": format!("0x{base:X}"), "unloaded": true }))
}

pub fn process_inject_dll(pid: u32, dll: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let dll = crate::application::mcp::util::validate_path(dll, "dll")?;
    crate::windows::process::process_ops::inject_dll(pid, std::path::Path::new(&dll))
        .map_err(|error| ToolError::from_io("inject dll", error))?;
    Ok(json!({ "pid": pid, "dll": dll, "injected": true }))
}

pub fn process_dump(pid: u32, full: bool, path: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let path = crate::application::mcp::util::validate_path(path, "path")?;
    crate::windows::process::process_ops::create_dump(pid, full, std::path::Path::new(&path))
        .map_err(|error| ToolError::from_io("create dump", error))?;
    Ok(json!({ "pid": pid, "full": full, "path": path, "written": true }))
}

pub fn process_module_dump_pe(pid: u32, base: &str, path: &str) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let base = parse_address(base, "base")?;
    let path = crate::application::mcp::util::validate_path(path, "path")?;
    let bytes = crate::windows::process::process_ops::dump_module_pe_with_options(
        pid, base, 0, false, false,
    )
    .map_err(|error| ToolError::from_io("dump module PE", error))?;
    crate::services::atomic_file::atomic_write(std::path::Path::new(&path), &bytes)
        .map_err(|error| ToolError::from_io("write module dump", error))?;
    Ok(json!({
        "pid": pid,
        "base": format!("0x{base:X}"),
        "path": path,
        "size": bytes.len(),
        "written": true,
    }))
}

pub fn process_kcb_symbols(pid: u32) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    let details =
        crate::windows::process::process_details::query_scoped(pid, ProcessDetailsScope::KCB)?;
    Ok(json!({
        "pid": pid,
        "table": detail_table_page(&details.kcb, None, None),
    }))
}

pub fn process_thread_stack_symbols(pid: u32, tid: u32) -> Result<Value, ToolError> {
    validate_pid(pid)?;
    if tid == 0 {
        return Err(ToolError::invalid("tid must be positive"));
    }
    let stack_table = crate::windows::process::process_details::query_thread_stack(pid, tid)?;
    let stack = detail_table_page(&stack_table, None, None);
    Ok(json!({ "pid": pid, "tid": tid, "stack": stack }))
}

pub fn mod_search(
    kind: usize,
    keyword: &str,
    workers: usize,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    let keyword = validate_name(keyword, "keyword")?;
    let progress_cancel = cancel.clone();
    let progress = Arc::new(
        crate::windows::system::mod_search::ModSearchProgress::new()
            .with_cancel_hook(move || progress_cancel.is_cancelled()),
    );
    let result = crate::windows::system::mod_search::search(kind, &keyword, workers, &progress);
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("module search cancelled"));
    }
    let rows = result?;
    Ok(json!({
        "total": rows.len(),
        "rows": rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, children: Vec<ProcessNode>) -> ProcessNode {
        ProcessNode {
            create_time: None,
            cpu: String::new(),
            name: name.into(),
            is_wow64: false,
            pid: "1".into(),
            ppid: String::new(),
            mem: String::new(),
            disk_r: String::new(),
            disk_w: String::new(),
            tcp_sent_rate: String::new(),
            tcp_received_rate: String::new(),
            tcp_sent_total: String::new(),
            tcp_received_total: String::new(),
            il: String::new(),
            path: String::new(),
            session: String::new(),
            user: String::new(),
            command_line: String::new(),
            description: String::new(),
            company: String::new(),
            version: String::new(),
            start_time: String::new(),
            suspended: false,
            signature: None,
            icon: None,
            children,
        }
    }

    fn build(roots: &[ProcessNode], limit: usize) -> (usize, bool) {
        let mut remaining = limit;
        let mut truncated = false;
        let mut out = Vec::new();
        for root in roots {
            if remaining == 0 {
                truncated = true;
                break;
            }
            push_tree_node(root, &mut remaining, &mut truncated, false, &mut out);
        }
        (limit - remaining, truncated)
    }

    #[test]
    fn process_vad_returns_paged_rows_for_current_process() {
        let value = process_vad(std::process::id(), Some(0), Some(5))
            .expect("current process VAD page");
        assert!(value["total"].as_u64().unwrap() > 0);
        assert_eq!(value["columns"].as_array().unwrap().len(), 5);
        assert!(!value["rows"].as_array().unwrap().is_empty());
        assert!(value["rows"].as_array().unwrap().len() <= 5);
    }

    #[test]
    fn tree_limit_is_a_global_node_budget() {
        let roots = vec![
            node("a", vec![node("a1", vec![]), node("a2", vec![])]),
            node("b", vec![node("b1", vec![])]),
        ];
        assert_eq!(build(&roots, 1), (1, true));
        assert_eq!(build(&roots, 3), (3, true));
        assert_eq!(build(&roots, 5), (5, false));
        assert_eq!(build(&roots, 10), (5, false));
    }
}
