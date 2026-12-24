//! 注册表、清理器与工具仓库的 headless 适配。

use std::sync::Arc;

use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::{
    page_bounds, parse_address, rows_page, validate_name, validate_path,
};
use crate::services::background::CancelToken;

pub fn registry_list_subkeys(
    path: &str,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let names = crate::windows::storage::storage::list_registry_subkey_names(&path)?;
    let total = names.len();
    let (offset, limit) = page_bounds(offset, limit);
    let page: Vec<String> = names.into_iter().skip(offset).take(limit).collect();
    Ok(json!({
        "path": path,
        "total": total,
        "offset": offset,
        "limit": limit,
        "names": page,
    }))
}

pub fn registry_list_values(
    path: &str,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    let rows = crate::windows::storage::storage::list_registry_values(&path)?;
    Ok(rows_page(&rows, offset, limit))
}

pub fn registry_read_value(key_path: &str, name: &str) -> Result<Value, ToolError> {
    let key_path = validate_path(key_path, "key_path")?;
    let (kind, text) =
        crate::windows::storage::storage::get_registry_value_for_edit(&key_path, name)?;
    Ok(json!({
        "key_path": key_path,
        "name": name,
        "kind": kind,
        "kind_name": registry_kind_name(kind),
        "value": text,
    }))
}

fn registry_kind_name(kind: u32) -> String {
    match kind {
        1 => "REG_SZ".into(),
        2 => "REG_EXPAND_SZ".into(),
        3 => "REG_BINARY".into(),
        4 => "REG_DWORD".into(),
        7 => "REG_MULTI_SZ".into(),
        11 => "REG_QWORD".into(),
        other => format!("REG_{other}"),
    }
}

fn parse_registry_kind(kind: &str) -> Result<u32, ToolError> {
    let trimmed = kind.trim();
    if let Ok(value) = parse_address(trimmed, "kind") {
        return u32::try_from(value)
            .map_err(|_| ToolError::invalid("registry kind exceeds 32-bit range"));
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "REG_SZ" | "SZ" | "STRING" => Ok(1),
        "REG_EXPAND_SZ" | "EXPAND_SZ" | "EXPAND_STRING" => Ok(2),
        "REG_BINARY" | "BINARY" => Ok(3),
        "REG_DWORD" | "DWORD" => Ok(4),
        "REG_MULTI_SZ" | "MULTI_SZ" => Ok(7),
        "REG_QWORD" | "QWORD" => Ok(11),
        other => Err(ToolError::invalid(format!(
            "unknown registry kind: {other}; expected REG_SZ/REG_EXPAND_SZ/REG_BINARY/REG_DWORD/REG_MULTI_SZ/REG_QWORD or numeric"
        ))),
    }
}

pub fn registry_create_key(parent: &str, name: &str) -> Result<Value, ToolError> {
    let parent = validate_path(parent, "parent")?;
    let name = validate_name(name, "name")?;
    let created = crate::windows::storage::storage::create_registry_key(&parent, &name)?;
    Ok(json!({ "path": created, "created": true }))
}

pub fn registry_set_value(
    key_path: &str,
    name: &str,
    kind: &str,
    data: &str,
) -> Result<Value, ToolError> {
    let key_path = validate_path(key_path, "key_path")?;
    let kind = parse_registry_kind(kind)?;
    crate::windows::storage::storage::set_registry_value(&key_path, name, kind, data)?;
    Ok(json!({
        "key_path": key_path,
        "name": name,
        "kind": kind,
        "kind_name": registry_kind_name(kind),
        "written": true,
    }))
}

pub fn registry_rename_key(
    parent: &str,
    old_name: &str,
    new_name: &str,
) -> Result<Value, ToolError> {
    let parent = validate_path(parent, "parent")?;
    let old_name = validate_name(old_name, "old_name")?;
    let new_name = validate_name(new_name, "new_name")?;
    crate::windows::storage::storage::rename_registry_key(&parent, &old_name, &new_name)?;
    Ok(json!({ "renamed": true, "name": new_name }))
}

pub fn registry_rename_value(
    key_path: &str,
    old_name: &str,
    new_name: &str,
) -> Result<Value, ToolError> {
    let key_path = validate_path(key_path, "key_path")?;
    let old_name = validate_name(old_name, "old_name")?;
    let new_name = validate_name(new_name, "new_name")?;
    crate::windows::storage::storage::rename_registry_value(&key_path, &old_name, &new_name)?;
    Ok(json!({ "renamed": true, "name": new_name }))
}

pub fn registry_delete_key(path: &str) -> Result<Value, ToolError> {
    let path = validate_path(path, "path")?;
    crate::windows::storage::storage::delete_registry_key(&path)?;
    Ok(json!({ "path": path, "deleted": true }))
}

pub fn registry_delete_value(key_path: &str, name: &str) -> Result<Value, ToolError> {
    let key_path = validate_path(key_path, "key_path")?;
    crate::windows::storage::storage::delete_registry_value(&key_path, name)?;
    Ok(json!({ "key_path": key_path, "name": name, "deleted": true }))
}

fn cluster_json(cluster: &crate::windows::storage::cleaner::JunkCluster, index: usize) -> Value {
    json!({
        "index": index,
        "kind": format!("{:?}", cluster.kind),
        "dir": cluster.dir,
        "file_count": cluster.file_count,
        "size": cluster.size,
        "permission_denied": cluster.has_permission_denied(),
        "has_failures": cluster.has_failures(),
    })
}

pub fn cleaner_scan(
    include_custom: bool,
    include_builtin: bool,
    custom_paths: &str,
    custom_exts: &str,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    if !include_custom && !include_builtin {
        return Err(ToolError::invalid("no clean scope selected"));
    }
    let (clusters, was_cancelled) = crate::windows::storage::cleaner::scan_junks_cancellable(
        include_custom,
        include_builtin,
        custom_paths,
        custom_exts,
        &|| cancel.is_cancelled(),
    );
    if was_cancelled || cancel.is_cancelled() {
        return Err(ToolError::cancelled("cleaner scan cancelled"));
    }
    let items: Vec<Value> = clusters
        .iter()
        .enumerate()
        .map(|(index, cluster)| cluster_json(cluster, index))
        .collect();
    let total_size: u64 = clusters.iter().map(|cluster| cluster.size).sum();
    let total_files: u64 = clusters.iter().map(|cluster| cluster.file_count).sum();
    Ok(json!({
        "total_clusters": items.len(),
        "total_files": total_files,
        "total_size": total_size,
        "clusters": items,
    }))
}

#[allow(clippy::too_many_arguments)]
pub fn cleaner_clean(
    include_custom: bool,
    include_builtin: bool,
    custom_paths: &str,
    custom_exts: &str,
    indices: Option<&[usize]>,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    if !include_custom && !include_builtin {
        return Err(ToolError::invalid("no clean scope selected"));
    }
    let (clusters, scan_cancelled) = crate::windows::storage::cleaner::scan_junks_cancellable(
        include_custom,
        include_builtin,
        custom_paths,
        custom_exts,
        &|| cancel.is_cancelled(),
    );
    if scan_cancelled || cancel.is_cancelled() {
        return Err(ToolError::cancelled("cleaner scan cancelled"));
    }
    let selected: Vec<_> = match indices {
        Some(indices) if !indices.is_empty() => clusters
            .into_iter()
            .enumerate()
            .filter(|(index, _)| indices.contains(index))
            .map(|(_, cluster)| cluster)
            .collect(),
        _ => clusters,
    };
    let result = crate::windows::storage::cleaner::clean_junks_cancellable(selected, &|| {
        cancel.is_cancelled()
    });
    if result.cancelled || cancel.is_cancelled() {
        return Err(ToolError::cancelled("cleaner cancelled"));
    }
    Ok(json!({
        "clusters": result.report.clusters,
        "entries": result.report.entries,
        "bytes": result.report.bytes,
        "failures": result.report.failures,
        "permission_denied": result.report.permission_denied,
        "remaining": result.remaining.len(),
    }))
}

fn tool_entry_json(entry: &crate::domain::toolrepo::ToolEntry) -> Value {
    json!({
        "type": entry.kind,
        "name": entry.name,
        "alias": entry.alias,
        "alias_zhcn": entry.alias_zhcn,
        "display_name": entry.display_name(),
        "ver": entry.ver,
        "exec": entry.exec,
        "uri": entry.uri,
        "category": entry.category,
        "category_zhcn": entry.category_zhcn,
        "pkgtype": entry.pkgtype,
        "pkgtype_zhcn": entry.pkgtype_zhcn,
        "descript": entry.descript,
        "descript_zhcn": entry.descript_zhcn,
        "icon": entry.icon,
    })
}

pub fn tool_repo_list(
    repo_dir: &str,
    search: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let repo_dir = validate_path(repo_dir, "repo_dir")?;
    let root = crate::windows::system::desktop::repo_root(&repo_dir);
    let manifest = root.join("toolrepo.json");
    let repo = crate::domain::toolrepo::ToolRepo::load(&manifest)
        .unwrap_or_else(|| crate::domain::toolrepo::ToolRepo::embedded().clone());
    let search = search.unwrap_or("").trim().to_ascii_lowercase();
    let filtered: Vec<_> = repo
        .tools
        .iter()
        .filter(|entry| {
            search.is_empty()
                || entry.name.to_ascii_lowercase().contains(&search)
                || entry.display_name().to_ascii_lowercase().contains(&search)
                || entry.category.to_ascii_lowercase().contains(&search)
        })
        .collect();
    let total = filtered.len();
    let (offset, limit) = page_bounds(offset, limit);
    let items: Vec<Value> = filtered
        .iter()
        .skip(offset)
        .take(limit)
        .map(|entry| tool_entry_json(entry))
        .collect();
    Ok(json!({
        "release": repo.release,
        "total": total,
        "offset": offset,
        "limit": limit,
        "tools": items,
    }))
}

pub fn tool_repo_update(repo_dir: &str, cancel: &CancelToken) -> Result<Value, ToolError> {
    let repo_dir = validate_path(repo_dir, "repo_dir")?;
    let progress_cancel = cancel.clone();
    let progress = Arc::new(
        crate::windows::storage::tool_repo::ToolProgress::new()
            .with_cancel_hook(move || progress_cancel.is_cancelled()),
    );
    let result = crate::windows::storage::tool_repo::sync_tool_repo(&repo_dir, &progress);
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("tool repo update cancelled"));
    }
    let repo = result?;
    Ok(json!({
        "release": repo.release,
        "tools": repo.tools.len(),
        "updated": true,
    }))
}

pub fn tool_download(
    repo_url: &str,
    repo_dir: &str,
    uri: &str,
    cancel: &CancelToken,
) -> Result<Value, ToolError> {
    let repo_url = validate_path(repo_url, "repo_url")?;
    let repo_dir = validate_path(repo_dir, "repo_dir")?;
    let uri = validate_name(uri, "uri")?;
    let progress_cancel = cancel.clone();
    let progress = Arc::new(
        crate::windows::storage::tool_repo::ToolProgress::new()
            .with_cancel_hook(move || progress_cancel.is_cancelled()),
    );
    let result = crate::windows::storage::tool_repo::download_tool_package(
        &repo_url, &uri, &repo_dir, &progress,
    );
    if cancel.is_cancelled() {
        return Err(ToolError::cancelled("tool download cancelled"));
    }
    result?;
    Ok(json!({ "uri": uri, "downloaded": true }))
}
