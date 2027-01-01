use std::fmt;

use super::manifest::{module_name, required_slot_groups};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolutionSource {
    BuiltinTable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SlotFailure {
    BuiltinNotCovered,
    InvalidValue(String),
}

impl fmt::Display for SlotFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BuiltinNotCovered => f.write_str("builtin snapshot not covered"),
            Self::InvalidValue(detail) => write!(f, "invalid value: {detail}"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SlotResolution {
    pub slot_id: u32,
    pub kind: u32,
    pub optional: bool,
    pub source: Option<ResolutionSource>,
    pub value: Option<u32>,
    pub failure: Option<SlotFailure>,
    pub attempts: Vec<(ResolutionSource, String)>,
}

impl SlotResolution {
    pub(crate) fn is_resolved(&self) -> bool {
        self.source.is_some() && self.value.is_some() && self.failure.is_none()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ResolutionReport {
    pub module_id: u32,
    pub slots: Vec<SlotResolution>,
}

impl ResolutionReport {
    pub(crate) fn total_slots(&self) -> usize {
        self.slots.len()
    }

    pub(crate) fn resolved_count(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_resolved()).count()
    }

    pub(crate) fn missing_optional_slots(&self) -> Vec<u32> {
        self.slots
            .iter()
            .filter(|slot| !slot.is_resolved() && slot.optional)
            .map(|slot| slot.slot_id)
            .collect()
    }

    pub(crate) fn missing_required_slots(&self) -> Vec<u32> {
        self.slots
            .iter()
            .filter(|slot| !slot.is_resolved() && !slot.optional)
            .map(|slot| slot.slot_id)
            .collect()
    }

    /// Evaluate module-level required functional groups against the resolved slots.
    /// Returns `(has_present_group, missing_slot_ids, missing_group_names)`.
    pub(crate) fn required_policy_status(&self) -> (bool, Vec<u32>, Vec<&'static str>) {
        let mut has_present_group = false;
        let mut missing_slots = Vec::new();
        let mut missing_groups = Vec::new();
        for group in required_slot_groups(self.module_id) {
            let group_present = group.slots.iter().any(|(slot_id, kind)| {
                self.slots
                    .iter()
                    .any(|slot| slot.slot_id == *slot_id && slot.kind == *kind)
            });
            if !group_present {
                continue;
            }
            has_present_group = true;
            let mut group_missing = false;
            for (slot_id, kind) in group.slots {
                let resolved = self.slots.iter().any(|slot| {
                    slot.slot_id == *slot_id && slot.kind == *kind && slot.is_resolved()
                });
                if !resolved {
                    group_missing = true;
                    if !missing_slots.contains(slot_id) {
                        missing_slots.push(*slot_id);
                    }
                }
            }
            if group_missing {
                missing_groups.push(group.name);
            }
        }
        (has_present_group, missing_slots, missing_groups)
    }

    pub(crate) fn summary(&self) -> String {
        format!(
            "module={} resolved={}/{} missing_optional={} missing_required={}",
            module_name(self.module_id),
            self.resolved_count(),
            self.total_slots(),
            self.missing_optional_slots().len(),
            self.missing_required_slots().len()
        )
    }

    #[cfg(test)]
    pub(crate) fn short_status(&self) -> String {
        let (policy_present, missing_policy, _) = self.required_policy_status();
        if !self.missing_required_slots().is_empty()
            || (policy_present && !missing_policy.is_empty())
        {
            return cpui::t!(
                "offset_resolution_failed",
                resolved = self.resolved_count(),
                total = self.total_slots()
            )
            .to_string();
        }
        if !self.missing_optional_slots().is_empty() {
            return cpui::t!(
                "offset_resolution_partial",
                resolved = self.resolved_count(),
                total = self.total_slots()
            )
            .to_string();
        }
        cpui::t!(
            "offset_resolution_ok",
            resolved = self.resolved_count(),
            total = self.total_slots()
        )
        .to_string()
    }

    pub(crate) fn log(&self) {
        log::info!("Offset resolution: {}", self.summary());
        let missing_required = self.missing_required_slots().len();
        let (policy_present, missing_policy, missing_groups) = self.required_policy_status();
        if missing_required > 0 || (policy_present && !missing_policy.is_empty()) {
            log::warn!(
                "Offset resolution incomplete: module={} resolved={}/{} missing_required={} missing_groups={:?}",
                module_name(self.module_id),
                self.resolved_count(),
                self.total_slots(),
                missing_required,
                missing_groups
            );
        }
        for slot in &self.slots {
            if !slot.is_resolved() {
                log::debug!(
                    "Offset slot unresolved: module={} slot={} failure={:?} attempts={:?}",
                    module_name(self.module_id),
                    slot.slot_id,
                    slot.failure,
                    slot.attempts
                );
            }
        }
    }
}
