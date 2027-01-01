use crate::application::error::KernelError;
use crate::app::MonitorRule;
use crate::windows::kernel::rules::{
    enforce_rule_snapshot, pull_events, start_monitor, stop_monitor, EventBatch, RuleSnapshot,
    RuleSpec,
};
use cpui::t;
use opensysview_proto::{
    event_decision, file_set_info_op, monitor_flags, network_op, rule_action, rule_domain,
    rule_network_field, MAX_EVENT_PULL_EVENTS,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

pub struct KernelMonitorSession {
    pub kind: usize,
    rx: Receiver<Result<EventBatch, KernelError>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl KernelMonitorSession {
    pub fn try_recv(&self) -> Result<Result<EventBatch, KernelError>, TryRecvError> {
        self.rx.try_recv()
    }
}

impl Drop for KernelMonitorSession {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn label_for(key: &str) -> String {
    match key {
        "rule_field_process" => t!("rule_field_process").to_string(),
        "rule_field_path" => t!("rule_field_path").to_string(),
        "rule_field_path_target" => t!("rule_field_path_target").to_string(),
        "ip_address" => t!("ip_address").to_string(),
        "port_header" => t!("port_header").to_string(),
        "condition_wildcard" => t!("condition_wildcard").to_string(),
        "condition_contains" => t!("condition_contains").to_string(),
        "condition_not_contains" => t!("condition_not_contains").to_string(),
        "condition_equals" => t!("condition_equals").to_string(),
        "condition_not_equals" => t!("condition_not_equals").to_string(),
        "condition_starts_with" => t!("condition_starts_with").to_string(),
        "condition_ends_with" => t!("condition_ends_with").to_string(),
        "block_create_process" => t!("block_create_process").to_string(),
        "block_terminate_process" => t!("block_terminate_process").to_string(),
        "block_open_process_handle" => t!("block_open_process_handle").to_string(),
        "block_load_module" => t!("block_load_module").to_string(),
        "block_create_file" => t!("block_create_file").to_string(),
        "block_read_file" => t!("block_read_file").to_string(),
        "block_write_file" => t!("block_write_file").to_string(),
        "block_delete_file" => t!("block_delete_file").to_string(),
        "block_rename_file" => t!("block_rename_file").to_string(),
        "block_hide_file" => t!("block_hide_file").to_string(),
        "block_create_registry_key" => t!("block_create_registry_key").to_string(),
        "block_write_registry_value" => t!("block_write_registry_value").to_string(),
        "block_access_registry" => t!("block_access_registry").to_string(),
        "block_delete_registry" => t!("block_delete_registry").to_string(),
        "block_network" => t!("block_network").to_string(),
        "block_network_send" => t!("block_network_send").to_string(),
        "block_network_recv" => t!("block_network_recv").to_string(),
        "protect_process_termination" => t!("protect_process_termination").to_string(),
        "protect_process_handle" => t!("protect_process_handle").to_string(),
        "deny_thread_terminate_handle" => t!("deny_thread_terminate_handle").to_string(),
        other => other.to_string(),
    }
}

fn label_is(value: &str, key: &str) -> bool {
    value.trim() == label_for(key)
}

fn condition_pattern(rule: &MonitorRule) -> Result<(String, bool), KernelError> {
    let value = rule.value.trim();
    if value.is_empty() {
        return Err(KernelError::Protocol(
            "intercept rule requires a non-empty value".into(),
        ));
    }
    let condition = rule.condition.trim();
    if label_is(condition, "condition_wildcard") {
        Ok((value.to_owned(), false))
    } else if label_is(condition, "condition_contains") {
        Ok((format!("*{value}*"), false))
    } else if label_is(condition, "condition_not_contains") {
        Ok((format!("*{value}*"), true))
    } else if label_is(condition, "condition_equals") {
        Ok((value.to_owned(), false))
    } else if label_is(condition, "condition_not_equals") {
        Ok((value.to_owned(), true))
    } else if label_is(condition, "condition_starts_with") {
        Ok((format!("{value}*"), false))
    } else if label_is(condition, "condition_ends_with") {
        Ok((format!("*{value}"), false))
    } else {
        Err(KernelError::Protocol(format!(
            "unsupported intercept rule condition: {condition}"
        )))
    }
}

fn action_mapping(label: &str) -> Option<(u32, u32, u32, u32)> {
    if label_is(label, "block_create_process") {
        Some((rule_domain::PROCESS_CREATE, rule_action::BLOCK, 0, 0))
    } else if label_is(label, "block_load_module") {
        Some((rule_domain::IMAGE_LOAD, rule_action::BLOCK, 0, 0))
    } else if label_is(label, "block_create_file") {
        Some((rule_domain::FILE_CREATE, rule_action::BLOCK, 0, 0))
    } else if label_is(label, "block_read_file") {
        Some((rule_domain::FILE_READ, rule_action::BLOCK, 0, 0))
    } else if label_is(label, "block_write_file") {
        Some((
            rule_domain::FILE_SET_INFO,
            rule_action::BLOCK,
            0,
            file_set_info_op::WRITE,
        ))
    } else if label_is(label, "block_delete_file") {
        Some((
            rule_domain::FILE_SET_INFO,
            rule_action::BLOCK,
            0,
            file_set_info_op::DELETE,
        ))
    } else if label_is(label, "block_rename_file") {
        Some((
            rule_domain::FILE_SET_INFO,
            rule_action::BLOCK,
            0,
            file_set_info_op::RENAME,
        ))
    } else if label_is(label, "block_hide_file") {
        Some((
            rule_domain::FILE_SET_INFO,
            rule_action::BLOCK,
            0,
            file_set_info_op::HIDE,
        ))
    } else if label_is(label, "block_create_registry_key")
        || label_is(label, "block_write_registry_value")
        || label_is(label, "block_access_registry")
        || label_is(label, "block_delete_registry")
    {
        Some((rule_domain::REGISTRY, rule_action::BLOCK, 0, 0))
    } else if label_is(label, "block_open_process_handle") {
        Some((rule_domain::HANDLE, rule_action::BLOCK, 0, 0))
    } else if label_is(label, "block_terminate_process")
        || label_is(label, "protect_process_termination")
        || label_is(label, "deny_thread_terminate_handle")
    {
        Some((rule_domain::HANDLE, rule_action::STRIP_ACCESS, 0x0001, 0))
    } else if label_is(label, "protect_process_handle") {
        Some((
            rule_domain::HANDLE,
            rule_action::STRIP_ACCESS,
            0x0001 | 0x0008 | 0x0020,
            0,
        ))
    } else if label_is(label, "block_network") {
        Some((rule_domain::NETWORK, rule_action::BLOCK, 0, 0))
    } else if label_is(label, "block_network_send") {
        Some((
            rule_domain::NETWORK,
            rule_action::BLOCK,
            0,
            network_op::SEND,
        ))
    } else if label_is(label, "block_network_recv") {
        Some((
            rule_domain::NETWORK,
            rule_action::BLOCK,
            0,
            network_op::RECV,
        ))
    } else {
        None
    }
}

/// Compile UI intercept rules into the shared rule snapshot model.
pub fn compile_intercept_rules(rules: &[MonitorRule]) -> Result<Vec<RuleSpec>, KernelError> {
    let mut compiled = Vec::with_capacity(rules.len());
    for (index, rule) in rules.iter().enumerate() {
        let (domain, action, strip_mask, access_mask) =
            action_mapping(rule.action.trim()).ok_or_else(|| {
                KernelError::Protocol(format!(
                    "unsupported intercept rule action: {}",
                    rule.action
                ))
            })?;
        let (pattern, negate) = condition_pattern(rule)?;
        let field = rule.field.trim();
        let process_pattern = |pattern: String| {
            if pattern.starts_with('*') || pattern.ends_with('*') {
                pattern
            } else {
                format!("*{pattern}*")
            }
        };
        let (subject_pattern, target_pattern, network_field) =
            if domain == rule_domain::NETWORK {
                if label_is(field, "rule_field_process") {
                    (process_pattern(pattern), String::new(), rule_network_field::NONE)
                } else if label_is(field, "rule_field_path") {
                    (pattern, String::new(), rule_network_field::NONE)
                } else if label_is(field, "ip_address") {
                    (
                        String::new(),
                        pattern,
                        rule_network_field::IP_ADDRESS,
                    )
                } else if label_is(field, "port_header") {
                    (String::new(), pattern, rule_network_field::PORT)
                } else {
                    return Err(KernelError::Protocol(format!(
                        "unsupported intercept rule field: {field}"
                    )));
                }
            } else if label_is(field, "rule_field_process") {
                (String::new(), process_pattern(pattern), rule_network_field::NONE)
            } else if label_is(field, "rule_field_path")
                || label_is(field, "rule_field_path_target")
            {
                (String::new(), pattern, rule_network_field::NONE)
            } else {
                return Err(KernelError::Protocol(format!(
                    "unsupported intercept rule field: {field}"
                )));
            };
        let mut spec = RuleSpec::new(
            (index as u64).saturating_add(1),
            index as u32,
            domain,
            action,
        );
        spec.subject_pattern = subject_pattern;
        spec.target_pattern = target_pattern;
        spec.network_field = network_field;
        spec.strip_mask = strip_mask;
        spec.access_mask = access_mask;
        spec.negate = negate;
        compiled.push(spec);
    }
    Ok(compiled)
}

/// Start a background R0 monitor session that periodically pulls `EVENT_PULL`.
pub fn start(
    kind: usize,
    rules: Option<Vec<RuleSpec>>,
    flags: u32,
) -> Result<KernelMonitorSession, KernelError> {
    if kind != 1 && kind != 2 {
        return Err(KernelError::Protocol("invalid kernel monitor kind".into()));
    }
    let compiled = match rules {
        Some(rules) => Some(RuleSnapshot::compile_for_driver(&rules)?),
        None => None,
    };
    let (tx, rx) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = std::thread::Builder::new()
        .name("osv-kernel-monitor".into())
        .spawn(move || {
            if let Some(snapshot) = compiled
                && let Err(error) = enforce_rule_snapshot(&snapshot)
            {
                let _ = tx.send(Err(error));
                return;
            }
            if let Err(error) = start_monitor(flags) {
                let _ = tx.send(Err(error));
                return;
            }
            let mut last_dropped = 0u64;
            let mut last_coalesced = 0u64;
            while !thread_stop.load(Ordering::Acquire) {
                let drained_full_batch = match pull_events(MAX_EVENT_PULL_EVENTS) {
                    Ok(batch) => {
                        let full_batch =
                            batch.events.len() >= MAX_EVENT_PULL_EVENTS as usize;
                        let counts_changed = batch.dropped_count != last_dropped
                            || batch.coalesced_count != last_coalesced;
                        last_dropped = batch.dropped_count;
                        last_coalesced = batch.coalesced_count;
                        if (!batch.events.is_empty() || counts_changed)
                            && tx.send(Ok(batch)).is_err()
                        {
                            break;
                        }
                        full_batch
                    }
                    Err(error) => {
                        let _ = tx.send(Err(error));
                        break;
                    }
                };
                if drained_full_batch {
                    continue;
                }
                for _ in 0..3 {
                    if thread_stop.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            let _ = stop_monitor();
        })
        .map_err(|error| {
            KernelError::Backend(crate::application::error::BackendError::io(
                "spawn kernel monitor thread",
                error,
            ))
        })?;
    Ok(KernelMonitorSession {
        kind,
        rx,
        stop,
        handle: Some(handle),
    })
}

pub fn monitor_all_flags() -> u32 {
    monitor_flags::ALL
}

pub fn event_decision_label(decision: u32) -> &'static str {
    match decision {
        event_decision::ALLOWED => "ALLOW",
        event_decision::BLOCKED => "BLOCK",
        event_decision::STRIPPED => "STRIP_ACCESS",
        event_decision::AUDITED => "AUDIT",
        _ => "UNKNOWN",
    }
}

pub fn event_domain_label(domain: u32) -> &'static str {
    match domain {
        rule_domain::FILE_CREATE => "FileCreate",
        rule_domain::FILE_SET_INFO => "FileSetInfo",
        rule_domain::FILE_READ => "FileRead",
        rule_domain::PROCESS_CREATE => "ProcessCreate",
        rule_domain::IMAGE_LOAD => "ImageLoad",
        rule_domain::REGISTRY => "Registry",
        rule_domain::HANDLE => "Handle",
        rule_domain::NETWORK => "Network",
        _ => "Other",
    }
}

/// Apply updated intercept rules without blocking the UI thread.
pub fn apply_rules_async(rules: Vec<RuleSpec>) {
    std::thread::spawn(move || {
        match RuleSnapshot::compile_for_driver(&rules) {
            Ok(snapshot) => {
                if let Err(error) = enforce_rule_snapshot(&snapshot) {
                    log::warn!("apply intercept rule snapshot failed: {error}");
                }
            }
            Err(error) => {
                log::warn!("compile intercept rule snapshot failed: {error}");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(field_key: &str, condition_key: &str, value: &str, action_key: &str) -> MonitorRule {
        MonitorRule {
            field: label_for(field_key),
            condition: label_for(condition_key),
            value: value.to_owned(),
            action: label_for(action_key),
            logic: String::new(),
        }
    }

    #[test]
    fn ui_intercept_rules_compile_to_rule_specs() {
        let rules = vec![
            rule("rule_field_path", "condition_wildcard", r"C:\Temp\*", "block_create_file"),
            rule("rule_field_process", "condition_contains", "notepad", "block_create_process"),
            rule("rule_field_path", "condition_starts_with", r"C:\Protected", "protect_process_handle"),
        ];
        let specs = compile_intercept_rules(&rules).expect("compile");
        assert_eq!(specs.len(), 3);
        assert_eq!(specs[0].domain, rule_domain::FILE_CREATE);
        assert_eq!(specs[0].action, rule_action::BLOCK);
        assert_eq!(specs[0].target_pattern, r"C:\Temp\*");
        assert_eq!(specs[1].domain, rule_domain::PROCESS_CREATE);
        assert_eq!(specs[1].target_pattern, "*notepad*");
        assert_eq!(specs[2].domain, rule_domain::HANDLE);
        assert_eq!(specs[2].action, rule_action::STRIP_ACCESS);
        assert_eq!(specs[2].strip_mask, 0x0001 | 0x0008 | 0x0020);
        let snapshot = RuleSnapshot::compile(&specs).expect("snapshot");
        assert_eq!(snapshot.rule_count(), 3);
    }

    #[test]
    fn negate_read_and_file_set_info_rules_compile() {
        let rules = vec![
            rule("rule_field_path", "condition_not_contains", "\\Temp\\", "block_read_file"),
            rule("rule_field_path", "condition_not_equals", r"C:\Temp\a.txt", "block_delete_file"),
            rule("rule_field_path", "condition_contains", "secret", "block_hide_file"),
            rule("rule_field_path", "condition_contains", "secret", "block_rename_file"),
        ];
        let specs = compile_intercept_rules(&rules).expect("compile");
        assert_eq!(specs[0].domain, rule_domain::FILE_READ);
        assert!(specs[0].negate);
        assert_eq!(specs[0].target_pattern, "*\\Temp\\*");
        let snapshot = RuleSnapshot::compile(&specs).expect("snapshot");
        let hit = snapshot
            .evaluate(rule_domain::FILE_READ, 1, 0, "", 0, r"\Device\HarddiskVolume3\Other\file.txt", 0)
            .expect("not_contains should match other path");
        assert!(hit.blocks());
        assert!(snapshot
            .evaluate(rule_domain::FILE_READ, 1, 0, "", 0, r"\Device\HarddiskVolume3\Temp\file.txt", 0)
            .is_none());
        assert_eq!(specs[1].access_mask, file_set_info_op::DELETE);
        assert!(specs[1].negate);
        assert_eq!(specs[2].access_mask, file_set_info_op::HIDE);
        assert_eq!(specs[3].access_mask, file_set_info_op::RENAME);
    }

    #[test]
    fn unsupported_ui_intercept_rule_is_rejected() {
        let rules = vec![rule("rule_field_path", "condition_contains", "x", "block_create_file")];
        let mut bad = rules.clone();
        bad[0].action = "unknown action".into();
        assert!(compile_intercept_rules(&bad).is_err());
        let mut bad_field = rules;
        bad_field[0].field = "unknown field".into();
        assert!(compile_intercept_rules(&bad_field).is_err());
        let network = vec![rule(
            "ip_address",
            "condition_wildcard",
            "127.0.0.1",
            "block_network_send",
        )];
        let specs = compile_intercept_rules(&network).expect("network rule");
        assert_eq!(specs[0].domain, rule_domain::NETWORK);
        assert_eq!(specs[0].action, rule_action::BLOCK);
        assert_eq!(specs[0].access_mask, network_op::SEND);
        assert_eq!(specs[0].network_field, rule_network_field::IP_ADDRESS);
        assert_eq!(specs[0].target_pattern, "127.0.0.1");
    }

    #[test]
    fn terminate_rule_strips_process_terminate_access() {
        let rules = vec![rule(
            "rule_field_process",
            "condition_contains",
            "notepad",
            "block_terminate_process",
        )];
        let specs = compile_intercept_rules(&rules).expect("compile");
        assert_eq!(specs[0].domain, rule_domain::HANDLE);
        assert_eq!(specs[0].action, rule_action::STRIP_ACCESS);
        assert_eq!(specs[0].strip_mask, 0x0001);
        assert_eq!(specs[0].target_pattern, "*notepad*");
    }
}
