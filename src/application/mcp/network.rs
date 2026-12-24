//! 网络连接、路由、防火墙、WFP、SPI 与端口扫描的 headless 适配。

use std::sync::Arc;

use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{rows_page, validate_name, validate_path};
use crate::services::background::CancelToken;

pub fn net_connections(
    search: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let rows = crate::windows::network::network::port_rows()?;
    let search = search.unwrap_or("").trim().to_ascii_lowercase();
    let filtered: Vec<Vec<String>> = if search.is_empty() {
        rows
    } else {
        rows.into_iter()
            .filter(|row| {
                row.iter()
                    .any(|value| value.to_ascii_lowercase().contains(&search))
            })
            .collect()
    };
    Ok(rows_page(&filtered, offset, limit))
}

pub fn net_interfaces() -> Result<Value, ToolError> {
    let adapters: Vec<Value> = crate::windows::network::network::adapter_addresses()
        .into_iter()
        .map(|(label, address)| json!({"label": label, "address": address}))
        .collect();
    let subnets = crate::windows::network::network::local_subnets();
    Ok(json!({
        "interfaces": adapters,
        "local_subnets": subnets,
    }))
}

pub fn tcp_close(local: &str, remote: &str) -> Result<Value, ToolError> {
    let local = validate_name(local, "local")?;
    let remote = validate_name(remote, "remote")?;
    crate::windows::network::network::close_tcp_connection(&local, &remote)?;
    Ok(json!({ "local": local, "remote": remote, "closed": true }))
}

pub fn route_interfaces() -> Result<Value, ToolError> {
    let interfaces = crate::windows::network::network::route_interfaces()?;
    let items: Vec<Value> = interfaces
        .into_iter()
        .map(|iface| json!({"index": iface.index, "alias": iface.alias}))
        .collect();
    Ok(json!({ "interfaces": items }))
}

pub fn route_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::network::network::route_rows()?;
    Ok(rows_page(&rows, offset, limit))
}

#[allow(clippy::too_many_arguments)]
pub fn route_add(
    destination: &str,
    mask: &str,
    gateway: &str,
    interface_index: u32,
    metric: u32,
    persistent: bool,
) -> Result<Value, ToolError> {
    crate::windows::network::network::add_route(
        destination.trim(),
        mask.trim(),
        gateway.trim(),
        interface_index,
        metric,
        persistent,
    )?;
    Ok(json!({
        "destination": destination,
        "mask": mask,
        "gateway": gateway,
        "interface_index": interface_index,
        "metric": metric,
        "persistent": persistent,
        "added": true,
    }))
}

pub fn route_delete(
    destination: &str,
    mask: &str,
    gateway: &str,
    interface_index: u32,
    metric: u32,
) -> Result<Value, ToolError> {
    crate::windows::network::network::delete_route(
        destination.trim(),
        mask.trim(),
        gateway.trim(),
        interface_index,
        metric,
    )?;
    Ok(json!({
        "destination": destination,
        "mask": mask,
        "gateway": gateway,
        "interface_index": interface_index,
        "metric": metric,
        "deleted": true,
    }))
}

pub fn firewall_rules_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let list = crate::windows::network::network::firewall_rule_rows()?;
    let mut value = rows_page(&list.rows, offset, limit);
    value["firewall_enabled"] = json!(list.enabled);
    Ok(value)
}

pub fn firewall_toggle(enabled: bool) -> Result<Value, ToolError> {
    crate::windows::network::network::set_firewall_enabled(enabled)?;
    Ok(json!({ "enabled": enabled }))
}

#[allow(clippy::too_many_arguments)]
pub fn firewall_rule_save(
    original_name: Option<&str>,
    name: &str,
    direction: &str,
    action: &str,
    protocol: &str,
    local_ports: &str,
    remote_ports: &str,
    program: &str,
    profiles: &str,
) -> Result<Value, ToolError> {
    let name = validate_name(name, "name")?;
    crate::windows::network::network::save_firewall_rule(
        crate::windows::network::network::FirewallRuleInput {
            original_name,
            name: &name,
            direction,
            action,
            protocol,
            local_ports,
            remote_ports,
            program,
            profiles,
        },
    )?;
    Ok(json!({ "name": name, "saved": true }))
}

pub fn firewall_rule_delete(name: &str) -> Result<Value, ToolError> {
    let name = validate_name(name, "name")?;
    crate::windows::network::network::delete_firewall_rule(&name)?;
    Ok(json!({ "name": name, "deleted": true }))
}

pub fn wfp_filters_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let rows = crate::windows::network::wfp::filter_rows()?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn wfp_filter_delete(filter_id: &str) -> Result<Value, ToolError> {
    let id = crate::application::mcp::util::parse_address(filter_id, "filter_id")?;
    crate::windows::network::wfp::delete_filter(id)?;
    Ok(json!({ "filter_id": id, "deleted": true }))
}

pub fn wfp_clear_blocks() -> Result<Value, ToolError> {
    let count = crate::windows::network::wfp::restore_all_network_access()?;
    Ok(json!({ "restored": count }))
}

pub fn wfp_network_access(path: &str, block: bool) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let count = if block {
        crate::windows::network::wfp::block_network_access(&path)?
    } else {
        crate::windows::network::wfp::restore_network_access(&path)?
    };
    Ok(json!({
        "path": path,
        "action": if block { "block" } else { "restore" },
        "count": count,
    }))
}

pub fn spi_list(offset: Option<u64>, limit: Option<u64>) -> Result<Value, ToolError> {
    let list = crate::windows::network::spi::rows()?;
    Ok(rows_page(&list.rows, offset, limit))
}

pub fn spi_action(action: &str, is_64: Option<bool>, id: Option<u32>) -> Result<Value, ToolError> {
    match action.trim().to_ascii_lowercase().as_str() {
        "remove" => {
            let is_64 = is_64.ok_or_else(|| ToolError::invalid("is_64 is required for remove"))?;
            let id = id.ok_or_else(|| ToolError::invalid("id is required for remove"))?;
            crate::windows::network::spi::remove_entry(is_64, id)?;
            Ok(json!({ "action": "remove", "is_64": is_64, "id": id, "removed": true }))
        }
        "backup_all" => {
            let count = crate::windows::network::spi::backup_all()?;
            Ok(json!({ "action": "backup_all", "count": count }))
        }
        "restore_all" => {
            let count = crate::windows::network::spi::restore_all()?;
            Ok(json!({ "action": "restore_all", "count": count }))
        }
        other => Err(ToolError::invalid(format!(
            "unknown SPI action: {other}; expected remove/backup_all/restore_all"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn port_scan(
    targets: &str,
    ports: &str,
    threads: Option<u32>,
    timeout_ms: Option<u64>,
    resolve_hostname: bool,
    probe_alive: bool,
    group_by_ip: bool,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    let targets = validate_name(targets, "targets")?;
    let ports = validate_name(ports, "ports")?;
    let options = crate::windows::network::network::PortScanOptions {
        targets,
        ports,
        threads: threads.unwrap_or(64).clamp(1, 256) as usize,
        timeout_ms: timeout_ms.unwrap_or(800).clamp(50, 10_000),
        resolve_hostname,
        probe_alive,
        group_by_ip,
    };
    let estimate = crate::windows::network::network::estimate_port_scan(&options)
        .map_err(ToolError::from_app)?;
    if estimate.worst_case_ms > crate::windows::network::network::MAX_PORT_SCAN_WORST_CASE_MS {
        return Err(ToolError::invalid(format!(
            "port scan budget exceeded: {probes} probes x {timeout} ms across {workers} workers is up to {worst} ms worst case (limit {limit} ms); reduce targets/ports or timeout_ms",
            probes = estimate.probes,
            timeout = estimate.timeout_ms,
            workers = estimate.workers,
            worst = estimate.worst_case_ms,
            limit = crate::windows::network::network::MAX_PORT_SCAN_WORST_CASE_MS,
        )));
    }
    let progress_cancel = cancel.clone();
    let progress = Arc::new(
        crate::windows::network::network::PortScanProgress::new()
            .with_cancel_hook(move || progress_cancel.is_cancelled()),
    );
    let result = crate::windows::network::network::scan_ports_detailed(&options, &progress);
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("port scan cancelled"));
    }
    let results = result?;
    let items: Vec<Value> = results
        .into_iter()
        .map(|item| {
            json!({
                "ip": item.ip,
                "hostname": item.hostname,
                "port": item.port,
                "service": item.service,
                "banner": item.banner,
            })
        })
        .collect();
    let (done, total) = progress.snapshot();
    Ok(json!({
        "total": items.len(),
        "probes_done": done,
        "probes_total": total,
        "truncated": progress.is_truncated(),
        "items": items,
    }))
}
