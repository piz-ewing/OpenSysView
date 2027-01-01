use crate::application::error::KernelError;
use crate::domain::process_details::DetailTable;
use cpui::t;
use opensysview_proto::{
    translate_cr3, translate_cr3_flags, translate_state, TranslateLevel, TranslateResponse,
};

const PHYSICAL_ADDRESS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

pub(crate) struct TranslationReport {
    pub pid: u32,
    pub response: TranslateResponse,
    pub levels: Vec<TranslateLevel>,
}

fn level_names(total_levels: usize) -> &'static [&'static str] {
    if total_levels >= 5 {
        &["PML5", "PML4", "PDPT", "PD", "PT"]
    } else {
        &["PML4", "PDPT", "PD", "PT"]
    }
}

fn state_name(state: u32) -> &'static str {
    match state {
        translate_state::MAPPED => "Mapped",
        translate_state::TABLE => "Table",
        translate_state::PAGE_FILE => "PageFile",
        translate_state::TRANSITION => "Transition",
        translate_state::PROTOTYPE => "Prototype",
        translate_state::DEMAND_ZERO => "DemandZero",
        _ => "Unmapped",
    }
}

fn page_size_name(page_size: u32) -> &'static str {
    match page_size {
        0x1000 => "4 KB",
        0x20_0000 => "2 MB",
        0x4000_0000 => "1 GB",
        _ => "-",
    }
}

fn cr3_kind_name(kind: u32) -> &'static str {
    match kind {
        translate_cr3::DIRECTORY_TABLE_BASE => "DirectoryTableBase",
        translate_cr3::USER_DIRECTORY_TABLE_BASE => "UserDirectoryTableBase",
        _ => "Attached CR3",
    }
}

fn cr3_value_text(value: u64) -> String {
    if value == 0 {
        "-".to_owned()
    } else {
        format!("0x{value:016X}")
    }
}

impl TranslationReport {
    pub(crate) fn loading_table() -> DetailTable {
        let mut table = Self::empty_table();
        table.row_keys.push("0".into());
        table.push(vec![
            "-".into(),
            "Loading".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
            "-".into(),
        ]);
        table
    }

    fn empty_table() -> DetailTable {
        DetailTable::new(
            &[
                ("Level", 64.0),
                ("State", 90.0),
                ("Entry Address", 140.0),
                ("Entry Value", 140.0),
                ("Page Frame", 140.0),
                ("Flags", 80.0),
                ("Range", 150.0),
            ],
            &[2, 3, 4, 5],
        )
    }

    pub(crate) fn query(pid: u32, address: u64) -> Result<Self, KernelError> {
        let (response, levels) = crate::windows::kernel::driver_control::with_driver(|driver| {
            driver.translate_virtual_address(pid, address)
        })?;
        Ok(Self {
            pid,
            response,
            levels,
        })
    }

    fn walked_levels(&self) -> impl Iterator<Item = (usize, &TranslateLevel)> {
        self.levels
            .iter()
            .enumerate()
            .take_while(|(_, level)| level.entry_physical != 0)
    }

    pub(crate) fn rows(&self) -> Vec<Vec<String>> {
        let names = level_names(self.response.level_count as usize);
        let total_walked = self.walked_levels().count();
        let mut rows = Vec::with_capacity(total_walked);
        for (depth, level) in self.walked_levels() {
            let is_final = depth + 1 == total_walked;
            let mut state = state_name(level.state);
            if is_final && level.state == translate_state::MAPPED {
                state = if self.response.page_size > 0x1000 {
                    "Large Page"
                } else {
                    "4KB Page"
                };
            }
            let frame = if depth + 1 < total_walked
                || (is_final
                    && matches!(
                        level.state,
                        translate_state::MAPPED | translate_state::TRANSITION
                    ))
            {
                level.entry_value & PHYSICAL_ADDRESS_MASK
            } else {
                0
            };
            let frame_text = if frame == 0 {
                "-".to_owned()
            } else {
                format!("0x{frame:016X}")
            };
            let range = if is_final && self.response.page_size > 0 {
                let align_mask = !(u64::from(self.response.page_size) - 1);
                let start = self.response.virtual_address & align_mask;
                let end = start.saturating_add(u64::from(self.response.page_size) - 1);
                format!("0x{start:X}-0x{end:X}")
            } else {
                "-".to_owned()
            };
            rows.push(vec![
                names.get(depth).copied().unwrap_or("-").to_owned(),
                state.to_owned(),
                format!("0x{:016X}", level.entry_physical),
                format!("0x{:016X}", level.entry_value),
                frame_text,
                format!("0x{:X}", self.response.flags),
                range,
            ]);
        }
        rows
    }

    pub(crate) fn detail_table(&self) -> DetailTable {
        let mut table = Self::empty_table();
        for row in self.rows() {
            table.row_keys.push(table.rows.len().to_string());
            table.push(row);
        }
        table
    }

    fn physical_address_text(&self) -> String {
        if self.response.physical_address == 0 {
            "-".to_owned()
        } else {
            format!("0x{:016X}", self.response.physical_address)
        }
    }

    fn kva_shadow_name(&self) -> &'static str {
        if self.response.cr3_flags & translate_cr3_flags::KVA_SHADOW != 0 {
            "Active"
        } else if self.response.cr3_kind == translate_cr3::ATTACHED {
            "Unknown"
        } else {
            "Inactive"
        }
    }

    pub(crate) fn summary(&self) -> String {
        format!(
            "PID: {}\nVA: 0x{:016X}\nPA: {}\nPage size: {}\nState: {}\nFlags: 0x{:X}\nCR3: {} ({})\nKernel CR3 (DTB): {}\nUser CR3 (UDTB): {}\nKVA Shadow: {}",
            self.pid,
            self.response.virtual_address,
            self.physical_address_text(),
            page_size_name(self.response.page_size),
            state_name(self.response.state),
            self.response.flags,
            cr3_value_text(self.response.cr3),
            cr3_kind_name(self.response.cr3_kind),
            cr3_value_text(self.response.directory_table_base),
            cr3_value_text(self.response.user_directory_table_base),
            self.kva_shadow_name()
        )
    }

    pub(crate) fn summary_table(&self) -> DetailTable {
        let name_header = t!("name").to_string();
        let value_header = t!("value").to_string();
        let mut table = DetailTable::new(&[(&name_header, 170.0), (&value_header, 800.0)], &[]);
        let mut push = |name: String, value: String| {
            table.push(vec![name, value]);
        };
        push(t!("pid").to_string(), self.pid.to_string());
        push(
            t!("virtual_address").to_string(),
            format!("0x{:016X}", self.response.virtual_address),
        );
        push(
            t!("physical_address").to_string(),
            self.physical_address_text(),
        );
        push(
            t!("page_size").to_string(),
            page_size_name(self.response.page_size).to_owned(),
        );
        push(
            t!("status").to_string(),
            state_name(self.response.state).to_owned(),
        );
        push(
            t!("flags").to_string(),
            format!("0x{:X}", self.response.flags),
        );
        push(
            "CR3".to_owned(),
            format!(
                "{} ({})",
                cr3_value_text(self.response.cr3),
                cr3_kind_name(self.response.cr3_kind)
            ),
        );
        push(
            "Kernel CR3 (DTB)".to_owned(),
            cr3_value_text(self.response.directory_table_base),
        );
        push(
            "User CR3 (UDTB)".to_owned(),
            cr3_value_text(self.response.user_directory_table_base),
        );
        push(
            "KVA Shadow".to_owned(),
            self.kva_shadow_name().to_owned(),
        );
        table
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(state: u32, page_size: u32, levels: Vec<TranslateLevel>) -> TranslationReport {
        TranslationReport {
            pid: 42,
            response: TranslateResponse {
                virtual_address: 0x1_0000_1234,
                physical_address: if state == translate_state::MAPPED {
                    0x2_5000_1234
                } else {
                    0
                },
                page_size,
                level_count: 4,
                flags: 0x8000_0067,
                state,
                cr3: 0x2_0000_0000,
                directory_table_base: 0x2_0000_0000,
                user_directory_table_base: 0x2_0000_0000,
                cr3_kind: translate_cr3::DIRECTORY_TABLE_BASE,
                cr3_flags: 0,
            },
            levels,
        }
    }

    #[test]
    fn mapped_level_rows_include_frame_range_and_flags() {
        let levels = vec![
            TranslateLevel {
                index: 0,
                state: translate_state::TABLE,
                entry_physical: 0x1000,
                entry_value: 0x2000_0000 | 0x67,
            },
            TranslateLevel {
                index: 1,
                state: translate_state::TABLE,
                entry_physical: 0x3000,
                entry_value: 0x4000_0000 | 0x67,
            },
            TranslateLevel {
                index: 2,
                state: translate_state::TABLE,
                entry_physical: 0x5000,
                entry_value: 0x6000_0000 | 0x67,
            },
            TranslateLevel {
                index: 3,
                state: translate_state::MAPPED,
                entry_physical: 0x7000,
                entry_value: 0x2_5000_0000 | 0x67,
            },
        ];
        let result = report(translate_state::MAPPED, 0x1000, levels);
        let rows = result.rows();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0][0], "PML4");
        assert_eq!(rows[3][0], "PT");
        assert_eq!(rows[3][1], "4KB Page");
        assert_eq!(rows[3][4], "0x0000000250000000");
        assert_eq!(rows[3][6], "0x100001000-0x100001FFF");
        assert!(result.summary().contains("PA: 0x0000000250001234"));
        let summary = result.summary_table();
        assert_eq!(summary.rows.len(), 10);
        assert_eq!(summary.rows[0][1], "42");
        assert_eq!(summary.rows[1][1], "0x0000000100001234");
        assert_eq!(summary.rows[2][1], "0x0000000250001234");
        assert_eq!(summary.rows[3][1], "4 KB");
        assert_eq!(summary.rows[4][1], "Mapped");
    }

    #[test]
    fn non_present_leaf_reports_software_state_and_stops_walk() {
        let levels = vec![
            TranslateLevel {
                index: 0,
                state: translate_state::TABLE,
                entry_physical: 0x1000,
                entry_value: 0x2000_0000 | 1,
            },
            TranslateLevel {
                index: 1,
                state: translate_state::TABLE,
                entry_physical: 0x3000,
                entry_value: 0x4000_0000 | 1,
            },
            TranslateLevel {
                index: 2,
                state: translate_state::TABLE,
                entry_physical: 0x5000,
                entry_value: 0x6000_0000 | 1,
            },
            TranslateLevel {
                index: 3,
                state: translate_state::PAGE_FILE,
                entry_physical: 0x7000,
                entry_value: 0x1234_5000 | 0x800,
            },
        ];
        let result = report(translate_state::PAGE_FILE, 0, levels);
        let rows = result.rows();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[3][1], "PageFile");
        assert_eq!(rows[3][4], "-");
        assert_eq!(rows[3][6], "-");
        assert!(result.summary().contains("State: PageFile"));
    }

    #[test]
    fn five_level_walk_uses_pml5_label() {
        let levels = vec![TranslateLevel {
            index: 0,
            state: translate_state::DEMAND_ZERO,
            entry_physical: 0x1000,
            entry_value: 0x20,
        }];
        let mut result = report(translate_state::DEMAND_ZERO, 0, levels);
        result.response.level_count = 5;
        let rows = result.rows();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], "PML5");
        assert_eq!(rows[0][1], "DemandZero");
    }

    #[test]
    fn user_translation_reports_udtb_and_active_kva_shadow() {
        let mut result = report(translate_state::UNMAPPED, 0, Vec::new());
        result.response.cr3 = 0x2_8000_0000;
        result.response.directory_table_base = 0x2_0000_0000;
        result.response.user_directory_table_base = 0x2_8000_0000;
        result.response.cr3_kind = translate_cr3::USER_DIRECTORY_TABLE_BASE;
        result.response.cr3_flags = translate_cr3_flags::KVA_SHADOW;
        let summary = result.summary();
        assert!(summary.contains("CR3: 0x0000000280000000 (UserDirectoryTableBase)"));
        assert!(summary.contains("Kernel CR3 (DTB): 0x0000000200000000"));
        assert!(summary.contains("User CR3 (UDTB): 0x0000000280000000"));
        assert!(summary.contains("KVA Shadow: Active"));
    }

    #[test]
    fn kernel_translation_reports_dtb_and_inactive_kva_shadow() {
        let mut result = report(translate_state::UNMAPPED, 0, Vec::new());
        result.response.cr3 = 0x2_0000_0000;
        result.response.directory_table_base = 0x2_0000_0000;
        result.response.user_directory_table_base = 0;
        result.response.cr3_kind = translate_cr3::DIRECTORY_TABLE_BASE;
        let summary = result.summary();
        assert!(summary.contains("CR3: 0x0000000200000000 (DirectoryTableBase)"));
        assert!(summary.contains("User CR3 (UDTB): -"));
        assert!(summary.contains("KVA Shadow: Inactive"));
    }

    #[test]
    fn attached_cr3_fallback_marks_kva_shadow_unknown() {
        let mut result = report(translate_state::UNMAPPED, 0, Vec::new());
        result.response.cr3 = 0x1_9000_0000;
        result.response.directory_table_base = 0;
        result.response.user_directory_table_base = 0;
        result.response.cr3_kind = translate_cr3::ATTACHED;
        let summary = result.summary();
        assert!(summary.contains("CR3: 0x0000000190000000 (Attached CR3)"));
        assert!(summary.contains("Kernel CR3 (DTB): -"));
        assert!(summary.contains("KVA Shadow: Unknown"));
    }
}
