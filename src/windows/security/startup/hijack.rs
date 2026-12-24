//! 镜像劫持（IFEO / LightweightCallHandlers / Htmlfile / App Paths）管理。

use super::*;
use crate::application::error::BackendError;

pub(crate) fn hijack_entry_icon(info: &EntryFileInfo) -> &'static str {
    if info.exists {
        "../assets/icons/systools/regedit.ico"
    } else {
        "../assets/icons/kernel/error.png"
    }
}

pub(crate) fn hijack_cells(
    name: String,
    kind: &str,
    path: String,
    info: &EntryFileInfo,
) -> Vec<String> {
    vec![
        name,
        kind.to_owned(),
        path,
        info.company.clone(),
        info.version.clone(),
        info.description.clone(),
    ]
}

pub(crate) fn lch_leaf_path(vendor: &str, event: &str, handler: &str) -> String {
    format!(
        r"SYSTEM\CurrentControlSet\Control\Network\LightweightCallHandlers\{vendor}\{event}\{handler}"
    )
}

pub(crate) fn lch_group_path(vendor: &str, event: &str) -> String {
    format!(r"SYSTEM\CurrentControlSet\Control\Network\LightweightCallHandlers\{vendor}\{event}")
}

pub(crate) fn resolve_lch_handler(
    exe_name: &str,
    dll_name: &str,
    function_entry: &str,
) -> Option<(&'static str, String, String)> {
    let exe = exe_name.trim();
    if !exe.is_empty() {
        return Some((
            "LCH EXE",
            exe.to_owned(),
            expand_windows_env(exe.trim_matches('"')),
        ));
    }
    let dll = dll_name.trim();
    if dll.is_empty() {
        return None;
    }
    let function_entry = function_entry.trim();
    let display = if function_entry.is_empty() {
        dll.to_owned()
    } else {
        format!("{dll} | FunctionEntry: {function_entry}")
    };
    Some((
        "LCH DLL",
        display,
        expand_windows_env(dll.trim_matches('"')),
    ))
}

pub(crate) fn collect_lch_children(root_key: &windows_registry::Key) -> Vec<TreeNode> {
    let mut children = Vec::new();
    for vendor in sorted_subkeys(root_key) {
        let vendor_path =
            format!(r"SYSTEM\CurrentControlSet\Control\Network\LightweightCallHandlers\{vendor}");
        let Ok(vendor_key) = open_key(
            windows_registry::LOCAL_MACHINE,
            &vendor_path,
            KEY_READ,
            KEY_WOW64_64KEY,
        ) else {
            continue;
        };
        for event in sorted_subkeys(&vendor_key) {
            let event_path = lch_group_path(&vendor, &event);
            let Ok(event_key) = open_key(
                windows_registry::LOCAL_MACHINE,
                &event_path,
                KEY_READ,
                KEY_WOW64_64KEY,
            ) else {
                continue;
            };
            for handler in sorted_subkeys(&event_key) {
                let handler_path = lch_leaf_path(&vendor, &event, &handler);
                let Ok(handler_key) = open_key(
                    windows_registry::LOCAL_MACHINE,
                    &handler_path,
                    KEY_READ,
                    KEY_WOW64_64KEY,
                ) else {
                    continue;
                };
                let exe_name = query_string_value(&handler_key, "ExeName").unwrap_or_default();
                let dll_name = query_string_value(&handler_key, "DllName").unwrap_or_default();
                let function_entry =
                    query_string_value(&handler_key, "FunctionEntryName").unwrap_or_default();
                let Some((kind, display, info_path)) =
                    resolve_lch_handler(&exe_name, &dll_name, &function_entry)
                else {
                    continue;
                };
                let info = entry_file_info(&info_path);
                let row_class = entry_row_class(&info);
                let name = format!("{vendor}\\{event}");
                let id = format!("hijack|lch|{vendor}|{event}|{handler}");
                children.push(TreeNode {
                    id: Some(id),
                    icon: Some(
                        if info.exists {
                            "../assets/icons/systools/regedit.ico"
                        } else {
                            "../assets/icons/kernel/error.png"
                        }
                        .into(),
                    ),
                    cells: hijack_cells(name, kind, display, &info),
                    children: None,
                    row_class,
                    check: Some(true),
                    resource: None,
                });
            }
        }
    }
    children
}

pub fn hijack_tree() -> Result<Vec<TreeNode>, BackendError> {
    let mut groups = Vec::new();
    // 1. Image File Execution Options
    let ifeo_base = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    let mut ifeo_children = Vec::new();
    if let Ok(root_key) = open_key(
        windows_registry::LOCAL_MACHINE,
        ifeo_base,
        KEY_READ,
        KEY_WOW64_64KEY,
    ) {
        for subkey in sorted_subkeys(&root_key) {
            let path = format!(r"{ifeo_base}\{subkey}");
            let Ok(key) = open_key(
                windows_registry::LOCAL_MACHINE,
                &path,
                KEY_READ,
                KEY_WOW64_64KEY,
            ) else {
                continue;
            };
            let debugger = query_string_value(&key, "Debugger");
            let Some(debugger) = debugger else {
                continue;
            };
            if debugger.trim().is_empty() {
                continue;
            }
            let debugger_path = expand_windows_env(debugger.trim());
            let info = entry_file_info(&debugger_path);
            let row_class = entry_row_class(&info);
            ifeo_children.push(TreeNode {
                id: Some(format!("hijack|ifeo|64|{subkey}")),
                icon: Some(hijack_entry_icon(&info).into()),
                cells: hijack_cells(subkey, "IFEO Debugger", debugger_path, &info),
                children: None,
                row_class,
                check: Some(true),
                resource: None,
            });
        }
    }
    groups.push(group_node(
        "hijack-group|ifeo",
        &format!(r"HKEY_LOCAL_MACHINE\{ifeo_base}"),
        "../assets/icons/systools/regedit.ico",
        ifeo_children,
    ));

    // 2. LightweightCallHandlers
    let lch_base = r"SYSTEM\CurrentControlSet\Control\Network\LightweightCallHandlers";
    let lch_children = if let Ok(root_key) = open_key(
        windows_registry::LOCAL_MACHINE,
        lch_base,
        KEY_READ,
        KEY_WOW64_64KEY,
    ) {
        collect_lch_children(&root_key)
    } else {
        Vec::new()
    };
    groups.push(group_node(
        "hijack-group|lightweight",
        &format!(r"HKEY_LOCAL_MACHINE\{lch_base}"),
        "../assets/icons/systools/regedit.ico",
        lch_children,
    ));

    // 3. Htmlfile shell open command
    let htmlfile_base = r"SOFTWARE\Classes\Htmlfile\Shell\Open\command";
    let mut htmlfile_children = Vec::new();
    if let Ok(key) = open_key(
        windows_registry::LOCAL_MACHINE,
        htmlfile_base,
        KEY_READ,
        KEY_WOW64_64KEY,
    ) {
        let command = query_string_value(&key, "").unwrap_or_default();
        if !command.trim().is_empty() {
            let command = expand_windows_env(command.trim());
            let info = entry_file_info(&command);
            let row_class = entry_row_class(&info);
            htmlfile_children.push(TreeNode {
                id: Some("hijack|htmlfile".into()),
                icon: Some(hijack_entry_icon(&info).into()),
                cells: hijack_cells("Command".into(), "Htmlfile Open Command", command, &info),
                children: None,
                row_class,
                check: Some(true),
                resource: None,
            });
        }
    }
    groups.push(group_node(
        "hijack-group|htmlfile",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Htmlfile\Shell\Open",
        "../assets/icons/systools/regedit.ico",
        htmlfile_children,
    ));

    // 4/5. App Paths (only entries with a non-empty default path)
    let app_paths_base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths";
    for (hive, root) in [
        ("HKLM", windows_registry::LOCAL_MACHINE),
        ("HKCU", windows_registry::CURRENT_USER),
    ] {
        let mut children = Vec::new();
        if let Ok(root_key) = open_key(root, app_paths_base, KEY_READ, KEY_WOW64_64KEY) {
            for subkey in sorted_subkeys(&root_key) {
                let path = format!(r"{app_paths_base}\{subkey}");
                let Ok(key) = open_key(root, &path, KEY_READ, KEY_WOW64_64KEY) else {
                    continue;
                };
                let value = query_string_value(&key, "").unwrap_or_default();
                if value.trim().is_empty() {
                    continue;
                }
                let path_text = expand_windows_env(value.trim().trim_matches('"'));
                let info = entry_file_info(&path_text);
                let row_class = entry_row_class(&info);
                children.push(TreeNode {
                    id: Some(format!("hijack|apppath|{hive}|{subkey}")),
                    icon: Some(hijack_entry_icon(&info).into()),
                    cells: hijack_cells(subkey.clone(), "AppPath", path_text, &info),
                    children: None,
                    row_class,
                    check: Some(true),
                    resource: None,
                });
            }
        }
        groups.push(group_node(
            &format!("hijack-group|apppath|{hive}"),
            &format!(
                "{}\\{}",
                if hive == "HKLM" {
                    "HKEY_LOCAL_MACHINE"
                } else {
                    "HKEY_CURRENT_USER"
                },
                app_paths_base
            ),
            "../assets/icons/systools/regedit.ico",
            children,
        ));
    }
    Ok(groups)
}

#[derive(Clone)]
pub(crate) enum DisabledHijackSource {
    Ifeo {
        view: String,
        subkey: String,
        value_type: u32,
        data: Vec<u8>,
    },
    Lch {
        vendor: String,
        event: String,
        handler: String,
        values: Vec<(String, u32, Vec<u8>)>,
    },
    Htmlfile {
        value_type: u32,
        data: Vec<u8>,
    },
    AppPath {
        hive: String,
        subkey: String,
        values: Vec<(String, u32, Vec<u8>)>,
    },
}

#[derive(Clone)]
pub(crate) struct DisabledHijack {
    pub id: String,
    pub group_id: String,
    pub cells: Vec<String>,
    pub icon: String,
    pub source: DisabledHijackSource,
    pub order: usize,
    pub prev_id: Option<String>,
    pub next_id: Option<String>,
}

pub(crate) fn hijack_view_flag(view: &str) -> u32 {
    if view == "32" {
        KEY_WOW64_32KEY
    } else {
        KEY_WOW64_64KEY
    }
}

pub(crate) fn find_raw_default(values: &[(String, u32, Vec<u8>)]) -> Option<(u32, Vec<u8>)> {
    values
        .iter()
        .find(|(name, _, _)| name.is_empty())
        .map(|(_, kind, data)| (*kind, data.clone()))
}

pub(crate) fn disable_hijack_item(id: &str) -> Result<DisabledHijack, BackendError> {
    let rest =
        strip_prefix(id, "hijack|").ok_or_else(|| BackendError::invalid_request("hijack_id"))?;
    let parts: Vec<&str> = rest.splitn(4, '|').collect();
    match parts.as_slice() {
        ["ifeo", view, subkey, ..] => {
            let path = format!(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{subkey}"
            );
            let key = open_key(
                windows_registry::LOCAL_MACHINE,
                &path,
                KEY_READ | KEY_SET_VALUE,
                hijack_view_flag(view),
            )?;
            let (value_type, data) = query_raw_value(&key, "Debugger")?;
            key.remove_value("Debugger")
                .map_err(|error| BackendError::other(error.to_string()))?;
            let raw_text = raw_value_text(value_type, &data);
            let display = expand_windows_env(raw_text.trim());
            let info = entry_file_info(&display);
            Ok(DisabledHijack {
                id: id.to_owned(),
                group_id: "hijack-group|ifeo".into(),
                cells: hijack_cells((*subkey).to_owned(), "IFEO Debugger", display, &info),
                icon: "../assets/icons/systools/regedit.ico".into(),
                source: DisabledHijackSource::Ifeo {
                    view: (*view).to_owned(),
                    subkey: (*subkey).to_owned(),
                    value_type,
                    data,
                },
                order: 0,
                prev_id: None,
                next_id: None,
            })
        }
        ["lch", vendor, event, handler] => {
            let path = lch_leaf_path(vendor, event, handler);
            let key = open_key(
                windows_registry::LOCAL_MACHINE,
                &path,
                KEY_READ,
                KEY_WOW64_64KEY,
            )?;
            let values = enum_raw_values(&key);
            let get_text = |name: &str| -> String {
                values
                    .iter()
                    .find(|(key, _, _)| key.eq_ignore_ascii_case(name))
                    .map(|(_, kind, data)| raw_value_text(*kind, data))
                    .unwrap_or_default()
            };
            let exe_name = get_text("ExeName");
            let dll_name = get_text("DllName");
            let function_entry = get_text("FunctionEntryName");
            let Some((kind, display, info_path)) =
                resolve_lch_handler(&exe_name, &dll_name, &function_entry)
            else {
                return Err(BackendError::not_found("lch_handler"));
            };
            let info = entry_file_info(&info_path);
            delete_registry_tree_root(windows_registry::LOCAL_MACHINE, &path, KEY_WOW64_64KEY)?;
            Ok(DisabledHijack {
                id: id.to_owned(),
                group_id: "hijack-group|lightweight".into(),
                cells: hijack_cells(format!("{vendor}\\{event}"), kind, display, &info),
                icon: "../assets/icons/systools/regedit.ico".into(),
                source: DisabledHijackSource::Lch {
                    vendor: (*vendor).to_owned(),
                    event: (*event).to_owned(),
                    handler: (*handler).to_owned(),
                    values,
                },
                order: 0,
                prev_id: None,
                next_id: None,
            })
        }
        ["htmlfile"] => {
            let path = r"SOFTWARE\Classes\Htmlfile\Shell\Open\command";
            let key = open_key(
                windows_registry::LOCAL_MACHINE,
                path,
                KEY_READ | KEY_SET_VALUE,
                KEY_WOW64_64KEY,
            )?;
            let (value_type, data) = query_raw_value(&key, "")?;
            key.remove_value("")
                .map_err(|error| BackendError::other(error.to_string()))?;
            let command = expand_windows_env(raw_value_text(value_type, &data).trim());
            let info = entry_file_info(&command);
            Ok(DisabledHijack {
                id: id.to_owned(),
                group_id: "hijack-group|htmlfile".into(),
                cells: hijack_cells("Command".into(), "Htmlfile Open Command", command, &info),
                icon: "../assets/icons/systools/regedit.ico".into(),
                source: DisabledHijackSource::Htmlfile { value_type, data },
                order: 0,
                prev_id: None,
                next_id: None,
            })
        }
        ["apppath", hive, subkey, ..] => {
            let root = if *hive == "HKCU" {
                windows_registry::CURRENT_USER
            } else {
                windows_registry::LOCAL_MACHINE
            };
            let path = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{subkey}");
            let key = open_key(root, &path, KEY_READ, KEY_WOW64_64KEY)?;
            let values = enum_raw_values(&key);
            let Some((value_type, data)) = find_raw_default(&values) else {
                return Err(BackendError::not_found("app_path"));
            };
            delete_registry_tree_root(root, &path, KEY_WOW64_64KEY)?;
            let raw_text = raw_value_text(value_type, &data);
            let display = expand_windows_env(raw_text.trim().trim_matches('"'));
            let info = entry_file_info(&display);
            Ok(DisabledHijack {
                id: id.to_owned(),
                group_id: format!("hijack-group|apppath|{hive}"),
                cells: hijack_cells((*subkey).to_owned(), "AppPath", display, &info),
                icon: "../assets/icons/systools/regedit.ico".into(),
                source: DisabledHijackSource::AppPath {
                    hive: (*hive).to_owned(),
                    subkey: (*subkey).to_owned(),
                    values,
                },
                order: 0,
                prev_id: None,
                next_id: None,
            })
        }
        _ => Err(BackendError::invalid_request("hijack_id")),
    }
}

pub(crate) fn restore_hijack_item(entry: &DisabledHijack) -> Result<String, BackendError> {
    let name = entry.cells.first().cloned().unwrap_or_default();
    match &entry.source {
        DisabledHijackSource::Ifeo {
            view,
            subkey,
            value_type,
            data,
        } => {
            let path = format!(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{subkey}"
            );
            let key = create_registry_key(
                windows_registry::LOCAL_MACHINE,
                &path,
                KEY_SET_VALUE,
                hijack_view_flag(view),
            )?;
            write_raw_value(&key, "Debugger", *value_type, data)?;
            Ok(name)
        }
        DisabledHijackSource::Lch {
            vendor,
            event,
            handler,
            values,
        } => {
            let path = lch_leaf_path(vendor, event, handler);
            let key = create_registry_key(
                windows_registry::LOCAL_MACHINE,
                &path,
                KEY_SET_VALUE,
                KEY_WOW64_64KEY,
            )?;
            let mut result = Ok(());
            for (value_name, value_type, data) in values {
                if let Err(error) = write_raw_value(&key, value_name, *value_type, data) {
                    result = Err(error);
                    break;
                }
            }
            result?;
            Ok(name)
        }
        DisabledHijackSource::Htmlfile { value_type, data } => {
            let path = r"SOFTWARE\Classes\Htmlfile\Shell\Open\command";
            let key = create_registry_key(
                windows_registry::LOCAL_MACHINE,
                path,
                KEY_SET_VALUE,
                KEY_WOW64_64KEY,
            )?;
            write_raw_value(&key, "", *value_type, data)?;
            Ok(name)
        }
        DisabledHijackSource::AppPath {
            hive,
            subkey,
            values,
        } => {
            let root = if hive == "HKCU" {
                windows_registry::CURRENT_USER
            } else {
                windows_registry::LOCAL_MACHINE
            };
            let path = format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{subkey}");
            let key = create_registry_key(root, &path, KEY_SET_VALUE, KEY_WOW64_64KEY)?;
            let mut result = Ok(());
            for (value_name, value_type, data) in values {
                if let Err(error) = write_raw_value(&key, value_name, *value_type, data) {
                    result = Err(error);
                    break;
                }
            }
            result?;
            Ok(name)
        }
    }
}

pub(crate) fn merge_disabled_hijack(nodes: &mut [TreeNode], disabled: &[DisabledHijack]) {
    let mut entries: Vec<&DisabledHijack> = disabled.iter().collect();
    entries.sort_by_key(|entry| entry.order);
    for entry in entries {
        let Some(group) = nodes
            .iter_mut()
            .find(|group| group.id.as_deref() == Some(entry.group_id.as_str()))
        else {
            continue;
        };
        let children = group.children.get_or_insert_with(Vec::new);
        let node = TreeNode {
            id: Some(entry.id.clone()),
            icon: Some(entry.icon.clone()),
            cells: entry.cells.clone(),
            children: None,
            row_class: Some("row-gray".to_owned()),
            check: Some(false),
            resource: None,
        };
        insert_disabled_node(
            children,
            node,
            entry.prev_id.as_deref(),
            entry.next_id.as_deref(),
            entry.order,
        );
    }
}

pub(crate) fn delete_registry_tree_root(
    root: &'static windows_registry::Key,
    subkey: &str,
    view: u32,
) -> Result<(), BackendError> {
    let (parent, leaf) = subkey
        .rsplit_once('\\')
        .ok_or_else(|| BackendError::invalid_request("registry_path"))?;
    let key = open_key(root, parent, KEY_SET_VALUE, view)?;
    key.remove_tree(leaf)
        .map_err(|error| BackendError::other(error.to_string()))
}

pub fn delete_hijack_item(id: &str) -> Result<String, BackendError> {
    let rest =
        strip_prefix(id, "hijack|").ok_or_else(|| BackendError::invalid_request("hijack_id"))?;
    let parts: Vec<&str> = rest.splitn(4, '|').collect();
    match parts.first().copied() {
        Some("ifeo") if parts.len() == 3 => {
            let (view, subkey) = (parts[1], parts[2]);
            let path = format!(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{subkey}"
            );
            remove_registry_value("HKLM", view, &path, "Debugger")?;
            Ok(subkey.to_owned())
        }
        Some("lch") if parts.len() == 4 => {
            let (vendor, event, handler) = (parts[1], parts[2], parts[3]);
            let path = lch_leaf_path(vendor, event, handler);
            delete_registry_tree_root(windows_registry::LOCAL_MACHINE, &path, KEY_WOW64_64KEY)?;
            Ok(format!("{vendor}\\{event}"))
        }
        Some("lightweight") if parts.len() == 2 => {
            let path = format!(
                r"SYSTEM\CurrentControlSet\Control\Network\LightweightCallHandlers\{}",
                parts[1]
            );
            delete_registry_tree_root(windows_registry::LOCAL_MACHINE, &path, KEY_WOW64_64KEY)?;
            Ok(parts[1].to_owned())
        }
        Some("htmlfile") => {
            remove_registry_value(
                "HKLM",
                "64",
                r"SOFTWARE\Classes\Htmlfile\Shell\Open\command",
                "",
            )?;
            Ok("Htmlfile".to_owned())
        }
        Some("apppath") if parts.len() == 3 => {
            let root = if parts[1] == "HKCU" {
                windows_registry::CURRENT_USER
            } else {
                windows_registry::LOCAL_MACHINE
            };
            let path = format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{}",
                parts[2]
            );
            delete_registry_tree_root(root, &path, KEY_WOW64_64KEY)?;
            Ok(parts[2].to_owned())
        }
        _ => Err(BackendError::invalid_request("hijack_id")),
    }
}
