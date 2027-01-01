use crate::windows::kernel::offsets::builtin;
use cpui::t;
use opensysview_proto::{
    module_offset_status, offset_module, ModuleFingerprint, OffsetModuleContext,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum OffsetStatusLevel {
    #[default]
    Disconnected,
    Ready,
    Partial,
    Missing,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OffsetStatusUiState {
    pub rows: Vec<Vec<String>>,
    pub status: String,
    pub diagnostics: String,
    pub level: OffsetStatusLevel,
}

#[cfg(test)]
pub(crate) const STATUS_ROW_COLUMNS: usize = 4;

fn module_context_status(context: &OffsetModuleContext) -> String {
    match context.status {
        module_offset_status::LOADED => String::new(),
        module_offset_status::NOT_LOADED => t!("offset_module_not_loaded").to_string(),
        module_offset_status::RSDS_UNAVAILABLE => t!("offset_module_no_rsds").to_string(),
        module_offset_status::SESSION_UNAVAILABLE => {
            t!("offset_module_session_unavailable").to_string()
        }
        _ => t!("offset_module_unsupported").to_string(),
    }
}

fn snapshot_binding_text(context: &OffsetModuleContext) -> String {
    if context.binding_state == 1 {
        t!("offset_module_bound").to_string()
    } else {
        t!("offset_module_unbound").to_string()
    }
}

fn build_rows_for(
    contexts: &[OffsetModuleContext],
    connected: bool,
) -> (Vec<Vec<String>>, Vec<String>, usize, usize, usize) {
    let mut rows = Vec::with_capacity(super::manifest::KERNEL_MODULES.len());
    let mut diagnostics = Vec::new();
    let mut matched_modules = 0usize;
    let mut missing_snapshot = 0usize;
    let mut partial_modules = 0usize;
    for spec in super::manifest::KERNEL_MODULES {
        let has_slots = super::manifest::MANIFEST_DESCRIPTORS
            .iter()
            .any(|descriptor| descriptor.module_id == spec.module_id);
        if !has_slots {
            rows.push(vec![
                spec.label.to_owned(),
                t!("offset_module_no_slots").to_string(),
                "-".to_owned(),
                "-".to_owned(),
            ]);
            continue;
        }
        let context = contexts
            .iter()
            .find(|context| context.module_id == spec.module_id);
        let (snapshot_col, provenance_col, binding_col) = if !connected {
            (
                t!("offset_module_disconnected").to_string(),
                "-".to_owned(),
                "-".to_owned(),
            )
        } else if let Some(context) = context {
            if context.status != module_offset_status::LOADED {
                (
                    module_context_status(context),
                    "-".to_owned(),
                    "-".to_owned(),
                )
            } else {
                match builtin::snapshot_info(spec.module_id, &context.fingerprint) {
                    Some(info) => {
                        matched_modules += 1;
                        let state = if info.cached {
                            t!(
                                "offset_module_snapshot_ready_cached",
                                build = info.os_build
                            )
                            .to_string()
                        } else {
                            t!(
                                "offset_module_snapshot_ready",
                                build = info.os_build
                            )
                            .to_string()
                        };
                        let provenance = t!(
                            "offset_module_provenance",
                            pdb = info.source_pdb,
                            private = info.source_private
                        )
                        .to_string();
                        let mut binding = snapshot_binding_text(context);
                        if !info.optional_missing.is_empty() {
                            partial_modules += 1;
                            let ids = info
                                .optional_missing
                                .iter()
                                .map(u32::to_string)
                                .collect::<Vec<_>>()
                                .join(",");
                            binding = format!(
                                "{}; {}",
                                binding,
                                t!(
                                    "offset_module_optional_missing",
                                    count = info.optional_missing.len(),
                                    slots = ids.as_str()
                                )
                            );
                        }
                        diagnostics.push(format!(
                            "module={} snapshot=ready name={} build={} origin={} entries={}/{} pdb={} private={} optional_missing={:?} binding={}",
                            spec.label,
                            info.name,
                            info.os_build,
                            if info.cached { "cache" } else { "builtin" },
                            info.entry_count,
                            info.declared_slots,
                            info.source_pdb,
                            info.source_private,
                            info.optional_missing,
                            context.binding_state
                        ));
                        (state, provenance, binding)
                    }
                    None => {
                        missing_snapshot += 1;
                        diagnostics.push(format!(
                            "module={} snapshot=missing fingerprint={} binding={}",
                            spec.label,
                            fingerprint_summary(&context.fingerprint),
                            context.binding_state
                        ));
                        (
                            t!("offset_module_snapshot_missing").to_string(),
                            "-".to_owned(),
                            "-".to_owned(),
                        )
                    }
                }
            }
        } else {
            (t!("offset_module_no_context").to_string(), "-".to_owned(), "-".to_owned())
        };
        rows.push(vec![
            spec.label.to_owned(),
            snapshot_col,
            provenance_col,
            binding_col,
        ]);
    }
    (rows, diagnostics, matched_modules, missing_snapshot, partial_modules)
}

fn fingerprint_summary(fingerprint: &ModuleFingerprint) -> String {
    format!(
        "size={:#x},ts={:#x},checksum={:#x},age={}",
        fingerprint.size_of_image,
        fingerprint.time_date_stamp,
        fingerprint.check_sum,
        fingerprint.pdb_age
    )
}

pub(crate) fn state_for_contexts(
    contexts: &[OffsetModuleContext],
    connected: bool,
    os_build: Option<u32>,
) -> OffsetStatusUiState {
    let (rows, diagnostics, matched, missing, partial) =
        build_rows_for(contexts, connected);
    let (level, status) = if !connected {
        (
            OffsetStatusLevel::Disconnected,
            t!("offset_status_disconnected").to_string(),
        )
    } else if missing > 0 {
        (
            OffsetStatusLevel::Missing,
            t!(
                "offset_status_summary_missing",
                matched = matched,
                missing = missing,
                build = os_build.unwrap_or(0)
            )
            .to_string(),
        )
    } else if partial > 0 {
        (
            OffsetStatusLevel::Partial,
            t!(
                "offset_status_summary_partial",
                matched = matched,
                partial = partial,
                build = os_build.unwrap_or(0)
            )
            .to_string(),
        )
    } else {
        (
            OffsetStatusLevel::Ready,
            t!(
                "offset_status_summary_ready",
                matched = matched,
                build = os_build.unwrap_or(0)
            )
            .to_string(),
        )
    };
    let mut diagnostic_lines = Vec::new();
    diagnostic_lines.push(format!(
        "os_build={} connected={} known_builds={:?}",
        os_build.unwrap_or(0),
        connected,
        builtin::known_builds()
    ));
    diagnostic_lines.extend(diagnostics);
    OffsetStatusUiState {
        rows,
        status,
        diagnostics: diagnostic_lines.join("\n"),
        level,
    }
}

pub(crate) fn refresh_ui_state() -> OffsetStatusUiState {
    if !crate::windows::kernel::driver_control::is_connected() {
        return state_for_contexts(&[], false, None);
    }
    match crate::windows::kernel::driver_control::with_driver(|driver| {
        driver.query_offset_context(module_mask_all())
    }) {
        Ok((header, contexts)) => {
            super::record_os_build(header.os_build);
            state_for_contexts(&contexts, true, Some(header.os_build))
        }
        Err(error) => {
            let mut state = state_for_contexts(&[], false, None);
            state.status = t!(
                "offset_status_refresh_failed",
                error = error.to_string()
            )
            .to_string();
            state
        }
    }
}

pub(crate) fn current_banner() -> Option<(String, OffsetStatusLevel)> {
    if !crate::windows::kernel::driver_control::is_connected() {
        return None;
    }
    let contexts = super::cached_contexts();
    if contexts.is_empty() {
        return None;
    }
    let state = state_for_contexts(&contexts, true, super::current_os_build());
    matches!(
        state.level,
        OffsetStatusLevel::Missing | OffsetStatusLevel::Partial
    )
    .then_some((state.status, state.level))
}

fn module_mask_all() -> u32 {
    ((1u32 << (offset_module::MAX + 1)) - 1) & !1
}

#[cfg(test)]
mod tests {
    use super::*;
    use opensysview_proto::{
        offset_module as om, ModuleFingerprint, OffsetModuleContext,
    };

    fn context(module_id: u32, status: u32, fingerprint: ModuleFingerprint) -> OffsetModuleContext {
        OffsetModuleContext {
            module_id,
            status,
            schema_version: 1,
            binding_state: 0,
            binding_generation: 0,
            bound_entry_count: 0,
            binding_digest: [0u8; 32],
            fingerprint,
        }
    }

    #[test]
    fn status_rows_cover_all_manifest_modules_when_disconnected() {
        let state = state_for_contexts(&[], false, None);
        assert_eq!(state.rows.len(), super::super::manifest::KERNEL_MODULES.len());
        assert_eq!(state.rows[0].len(), STATUS_ROW_COLUMNS);
        assert_eq!(state.level, OffsetStatusLevel::Disconnected);
        assert!(state.status.contains("offset_status_disconnected"));
    }

    #[test]
    fn status_reports_missing_snapshot_for_unmatched_fingerprint() {
        let mut fingerprint = ModuleFingerprint::default();
        fingerprint.size_of_image = 0x1234;
        let contexts = vec![context(
            om::NTOSKRNL,
            module_offset_status::LOADED,
            fingerprint,
        )];
        let state = state_for_contexts(&contexts, true, Some(99999));
        assert!(state.status.contains("offset_status_summary_missing"));
        assert!(state.rows[0][1].contains("offset_module_snapshot_missing"));
        assert!(state.diagnostics.contains("module=ntoskrnl snapshot=missing"));
        assert!(!state.diagnostics.contains("C:\\"));
    }

    #[test]
    fn status_reports_ready_snapshot_with_provenance() {
        let fingerprint =
            super::super::builtin::baseline_fingerprint(om::NTOSKRNL, 26300)
                .expect("ntoskrnl fingerprint");
        let mut ctx = context(om::NTOSKRNL, module_offset_status::LOADED, fingerprint);
        ctx.binding_state = 1;
        let state = state_for_contexts(&[ctx], true, Some(26300));
        assert_eq!(state.level, OffsetStatusLevel::Ready);
        assert!(state.status.contains("offset_status_summary_ready"));
        assert!(state.rows[0][1].contains("offset_module_snapshot_ready"));
        assert!(state.rows[0][2].contains("offset_module_provenance"));
        assert!(state.rows[0][3].contains("offset_module_bound"));
        assert!(state.diagnostics.contains("entries=171/171"));
        assert!(!state.diagnostics.contains("C:\\"));
    }

    #[test]
    fn status_skips_module_without_declared_slots() {
        let fingerprint = ModuleFingerprint::default();
        let contexts = vec![context(
            om::FWPKCLNT,
            module_offset_status::LOADED,
            fingerprint,
        )];
        let state = state_for_contexts(&contexts, true, Some(26200));
        assert_eq!(state.level, OffsetStatusLevel::Ready);
        let fwpkclnt = state
            .rows
            .iter()
            .find(|row| row[0] == "fwpkclnt")
            .expect("fwpkclnt row");
        assert!(fwpkclnt[1].contains("offset_module_no_slots"));
        assert!(!state.diagnostics.contains("module=fwpkclnt snapshot=missing"));
    }

}
