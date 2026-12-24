//! 内核内存统计：使用 GetPerformanceInfo 获取系统内存指标（普通权限）。

use crate::application::error::BackendError;
use cpui::t;
use std::mem::size_of;
use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};

fn format_bytes(bytes: u64) -> String {
    let gb = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    let mb = bytes as f64 / (1024.0 * 1024.0);
    format!("{gb:.2} GB ({mb:.2} MB)")
}

pub fn memory_stats() -> Result<Vec<Vec<String>>, BackendError> {
    let mut info = PERFORMANCE_INFORMATION::default();
    let ok = unsafe { GetPerformanceInfo(&mut info, size_of::<PERFORMANCE_INFORMATION>() as u32) };
    if ok == 0 {
        return Err(BackendError::last_os("Win32"));
    }
    let page_size = info.PageSize as u64;
    let bytes = |pages: usize| (pages as u64).saturating_mul(page_size);
    let total = bytes(info.PhysicalTotal);
    let available = bytes(info.PhysicalAvailable);
    let usage = if total > 0 {
        (total.saturating_sub(available) as f64) * 100.0 / total as f64
    } else {
        0.0
    };
    Ok(vec![
        vec![
            t!("memstat_page_size").to_string(),
            format!("{} KB", page_size / 1024),
        ],
        vec![t!("memstat_usage").to_string(), format!("{usage:.2}%")],
        vec![
            t!("memstat_physical_total").to_string(),
            format_bytes(total),
        ],
        vec![
            t!("memstat_physical_available").to_string(),
            format_bytes(available),
        ],
        vec![
            t!("memstat_kernel_usage").to_string(),
            format_bytes(bytes(info.KernelTotal)),
        ],
        vec![
            t!("memstat_paged_pool").to_string(),
            format_bytes(bytes(info.KernelPaged)),
        ],
        vec![
            t!("memstat_nonpaged_pool").to_string(),
            format_bytes(bytes(info.KernelNonpaged)),
        ],
        vec![
            t!("memstat_system_cache").to_string(),
            format_bytes(bytes(info.SystemCache)),
        ],
        vec![
            t!("memstat_commit_total").to_string(),
            format_bytes(bytes(info.CommitTotal)),
        ],
        vec![
            t!("memstat_commit_limit").to_string(),
            format_bytes(bytes(info.CommitLimit)),
        ],
        vec![
            t!("memstat_commit_peak").to_string(),
            format_bytes(bytes(info.CommitPeak)),
        ],
    ])
}

struct ArchitectureSlot {
    name: &'static str,
    /// Start offset from the kernel address-space base, in quarter page-table slots
    /// (a quarter slot is 128 GiB for a 4-level 4 KiB-page x64 layout).
    start_quarter_slots: u64,
    length_quarter_slots: u64,
    access: &'static str,
    description: &'static str,
}

/// Architectural slot layout relative to the detected kernel base; concrete
/// addresses are derived at runtime from the OS-reported user/kernel split and
/// the active page-table geometry.
const ARCHITECTURE_SLOTS: &[ArchitectureSlot] = &[
    ArchitectureSlot {
        name: "memlayout_hal_loader",
        start_quarter_slots: 1016,
        length_quarter_slots: 8,
        access: "memlayout_access_kernel",
        description: "memlayout_hal_loader_desc",
    },
    ArchitectureSlot {
        name: "memlayout_pfn_nonpaged",
        start_quarter_slots: 980,
        length_quarter_slots: 36,
        access: "memlayout_access_kernel_rw",
        description: "memlayout_pfn_nonpaged_desc",
    },
    ArchitectureSlot {
        name: "memlayout_dynamic_kernel",
        start_quarter_slots: 972,
        length_quarter_slots: 8,
        access: "memlayout_access_kernel_rw",
        description: "memlayout_dynamic_kernel_desc",
    },
    ArchitectureSlot {
        name: "memlayout_session_space",
        start_quarter_slots: 968,
        length_quarter_slots: 4,
        access: "memlayout_access_kernel_rw",
        description: "memlayout_session_space_desc",
    },
    ArchitectureSlot {
        name: "memlayout_paged_system",
        start_quarter_slots: 965,
        length_quarter_slots: 3,
        access: "memlayout_access_kernel_rw",
        description: "memlayout_paged_system_desc",
    },
    ArchitectureSlot {
        name: "memlayout_system_pte",
        start_quarter_slots: 964,
        length_quarter_slots: 1,
        access: "memlayout_access_kernel_rw",
        description: "memlayout_system_pte_desc",
    },
    ArchitectureSlot {
        name: "memlayout_loader_mappings",
        start_quarter_slots: 960,
        length_quarter_slots: 4,
        access: "memlayout_access_kernel",
        description: "memlayout_loader_mappings_desc",
    },
    ArchitectureSlot {
        name: "memlayout_shared_page",
        start_quarter_slots: 956,
        length_quarter_slots: 4,
        access: "memlayout_access_kernel",
        description: "memlayout_shared_page_desc",
    },
    ArchitectureSlot {
        name: "memlayout_hyperspace",
        start_quarter_slots: 952,
        length_quarter_slots: 4,
        access: "memlayout_access_kernel",
        description: "memlayout_hyperspace_desc",
    },
    ArchitectureSlot {
        name: "memlayout_four_level",
        start_quarter_slots: 948,
        length_quarter_slots: 4,
        access: "memlayout_access_kernel",
        description: "memlayout_four_level_desc",
    },
];

/// Address covered by one top-level page-table entry: page_size * entries^3.
fn x64_top_level_slot_span(page_size: u64) -> u64 {
    let entries = page_size / std::mem::size_of::<u64>() as u64;
    page_size
        .saturating_mul(entries)
        .saturating_mul(entries)
        .saturating_mul(entries)
}

/// Derive the kernel half start from the highest user-mode address reported by
/// the OS, instead of hard-coding the canonical split.
pub(crate) fn kernel_space_start(highest_user: u64) -> u64 {
    if usize::BITS >= 64 && highest_user > u32::MAX as u64 {
        let user_limit = highest_user.saturating_add(1).next_power_of_two();
        !(user_limit.saturating_sub(1))
    } else if highest_user >= 0xBFFF_0000 {
        0xC000_0000
    } else {
        0x8000_0000
    }
}

fn format_layout_address(address: u64) -> String {
    format!("0x{address:X}")
}

fn format_layout_size(bytes: u64) -> String {
    crate::domain::common::format_size(bytes)
}

struct BigPoolEntry {
    nonpaged: bool,
    size: u64,
    address: u64,
    tag: String,
}

struct PoolTagEntry {
    tag: String,
    paged_allocs: u32,
    paged_frees: u32,
    paged_used: u64,
    nonpaged_allocs: u32,
    nonpaged_frees: u32,
    nonpaged_used: u64,
}

fn pool_tag_text(bytes: [u8; 4]) -> String {
    if bytes.iter().all(|b| *b == 0) {
        return "<unnamed>".into();
    }
    let text: String = bytes
        .iter()
        .map(|b| {
            if (0x20..=0x7E).contains(b) {
                *b as char
            } else {
                '.'
            }
        })
        .collect();
    if text.trim().is_empty() {
        "<unnamed>".into()
    } else {
        text
    }
}

fn system_big_pool_entries() -> Result<Vec<BigPoolEntry>, i32> {
    const SYSTEM_BIG_POOL_INFORMATION: u32 = 66;
    const BIG_POOL_ENTRY_SIZE_X64: usize = 24;
    if usize::BITS != 64 {
        log::warn!("BigPool 条目布局仅实现了 64 位目标");
        return Ok(Vec::new());
    }
    let buffer = match crate::windows::kernel::nt_query::query_system_information(
        SYSTEM_BIG_POOL_INFORMATION,
        1024,
        64 * 1024 * 1024,
    ) {
        Ok(buffer) => buffer,
        Err(crate::windows::kernel::nt_query::STATUS_INFO_LENGTH_MISMATCH) => return Ok(Vec::new()),
        Err(status) => return Err(status),
    };
    let buffer = buffer.bytes();
    if buffer.len() < 8 {
        return Ok(Vec::new());
    }
    let count = u32::from_ne_bytes(buffer[0..4].try_into().unwrap_or([0; 4])) as usize;
    let mut entries = Vec::with_capacity(count);
    let entry_size = BIG_POOL_ENTRY_SIZE_X64;
    for index in 0..count {
        let offset = 8 + index * entry_size;
        if offset + entry_size > buffer.len() {
            break;
        }
        let raw_address = u64::from_ne_bytes(buffer[offset..offset + 8].try_into().unwrap());
        let size = u64::from_ne_bytes(buffer[offset + 8..offset + 16].try_into().unwrap());
        let tag_bytes = [
            buffer[offset + 16],
            buffer[offset + 17],
            buffer[offset + 18],
            buffer[offset + 19],
        ];
        entries.push(BigPoolEntry {
            nonpaged: raw_address & 1 != 0,
            size,
            address: raw_address & !0xF,
            tag: pool_tag_text(tag_bytes),
        });
    }
    Ok(entries)
}

fn system_pool_tag_entries() -> Result<Vec<PoolTagEntry>, i32> {
    const SYSTEM_POOL_TAG_INFORMATION: u32 = 22;
    const POOL_TAG_ENTRY_SIZE_X64: usize = 40;
    if usize::BITS != 64 {
        log::warn!("PoolTag 条目布局仅实现了 64 位目标");
        return Ok(Vec::new());
    }
    let buffer = match crate::windows::kernel::nt_query::query_system_information(
        SYSTEM_POOL_TAG_INFORMATION,
        4096,
        64 * 1024 * 1024,
    ) {
        Ok(buffer) => buffer,
        Err(crate::windows::kernel::nt_query::STATUS_INFO_LENGTH_MISMATCH) => return Ok(Vec::new()),
        Err(status) => return Err(status),
    };
    let buffer = buffer.bytes();
    if buffer.len() < 8 {
        return Ok(Vec::new());
    }
    let count = u32::from_ne_bytes(buffer[0..4].try_into().unwrap_or([0; 4])) as usize;
    let entry_size = POOL_TAG_ENTRY_SIZE_X64;
    let mut entries = Vec::with_capacity(count.min(8192));
    for index in 0..count.min(8192) {
        let offset = 8 + index * entry_size;
        if offset + entry_size > buffer.len() {
            break;
        }
        let tag_bytes = [
            buffer[offset],
            buffer[offset + 1],
            buffer[offset + 2],
            buffer[offset + 3],
        ];
        entries.push(PoolTagEntry {
            tag: pool_tag_text(tag_bytes),
            paged_allocs: u32::from_ne_bytes(buffer[offset + 4..offset + 8].try_into().unwrap()),
            paged_frees: u32::from_ne_bytes(buffer[offset + 8..offset + 12].try_into().unwrap()),
            paged_used: u64::from_ne_bytes(buffer[offset + 16..offset + 24].try_into().unwrap()),
            nonpaged_allocs: u32::from_ne_bytes(
                buffer[offset + 24..offset + 28].try_into().unwrap(),
            ),
            nonpaged_frees: u32::from_ne_bytes(
                buffer[offset + 28..offset + 32].try_into().unwrap(),
            ),
            nonpaged_used: u64::from_ne_bytes(buffer[offset + 32..offset + 40].try_into().unwrap()),
        });
    }
    Ok(entries)
}

fn layout_leaf(id: impl Into<String>, cells: Vec<String>) -> crate::data::TreeNode {
    crate::data::TreeNode {
        id: Some(id.into()),
        icon: None,
        cells,
        children: None,
        row_class: None,
        check: None,
        resource: None,
    }
}

fn boundary_row(
    label: &str,
    address: u64,
    size: &str,
    access: &str,
    desc: &str,
) -> crate::data::TreeNode {
    let text = format_layout_address(address);
    layout_leaf(
        format!("memlayout-detected-{label}"),
        vec![
            label.to_owned(),
            text.clone(),
            text,
            size.to_owned(),
            access.to_owned(),
            desc.to_owned(),
        ],
    )
}

fn layout_group(
    id: &str,
    cells: Vec<String>,
    children: Vec<crate::data::TreeNode>,
) -> crate::data::TreeNode {
    crate::data::TreeNode {
        id: Some(id.to_owned()),
        icon: Some("../assets/icons/procs/folder.png".into()),
        cells,
        children: if children.is_empty() {
            None
        } else {
            Some(children)
        },
        row_class: Some("row-group".into()),
        check: None,
        resource: None,
    }
}

pub const MEMORY_LAYOUT_DEFAULT_COLLAPSED: &[&str] = &[
    "memlayout-big-pool",
    "memlayout-nonpaged-pool",
    "memlayout-paged-pool",
];

fn pool_tag_group(
    id: &str,
    name: &str,
    access: &str,
    description: &str,
    paged: bool,
    result: &Result<Vec<PoolTagEntry>, i32>,
) -> crate::data::TreeNode {
    let mut children = Vec::new();
    let group_description = match result {
        Ok(tags) => {
            for (index, tag) in tags.iter().enumerate() {
                let (used, allocs, frees) = if paged {
                    (tag.paged_used, tag.paged_allocs, tag.paged_frees)
                } else {
                    (tag.nonpaged_used, tag.nonpaged_allocs, tag.nonpaged_frees)
                };
                if used == 0 && allocs == 0 && frees == 0 {
                    continue;
                }
                let active = allocs.saturating_sub(frees);
                children.push(layout_leaf(
                    format!("{id}-tag-{index}"),
                    vec![
                        format!("Pool Tag [{}]", tag.tag),
                        "-".into(),
                        "-".into(),
                        format_layout_size(used),
                        access.to_owned(),
                        format!(
                            "Pool tag: {}; current usage: {}; allocations: {}; frees: {}; active allocations: {}.",
                            tag.tag,
                            format_layout_size(used),
                            allocs,
                            frees,
                            active
                        ),
                    ],
                ));
            }
            description.to_owned()
        }
        Err(status) => format!(
            "SystemPoolTagInformation query failed with NTSTATUS 0x{:08X}.",
            *status as u32
        ),
    };
    layout_group(
        id,
        vec![
            name.to_owned(),
            String::new(),
            String::new(),
            String::new(),
            access.to_owned(),
            group_description,
        ],
        children,
    )
}

pub fn memory_layout_tree() -> Vec<crate::data::TreeNode> {
    let sys_info = unsafe {
        let mut info: windows_sys::Win32::System::SystemInformation::SYSTEM_INFO =
            std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetSystemInfo(&mut info);
        info
    };
    let highest_user = sys_info.lpMaximumApplicationAddress as usize as u64;
    let kernel_start = kernel_space_start(highest_user);
    let page_size = u64::from(sys_info.dwPageSize).max(4096);
    let slot_span = x64_top_level_slot_span(page_size).max(4);
    let quarter_slot = slot_span / 4;
    let shared_slot_start = ARCHITECTURE_SLOTS
        .iter()
        .find(|slot| slot.name == "memlayout_shared_page")
        .map(|slot| slot.start_quarter_slots)
        .unwrap_or(956);
    let mut detected_children = Vec::new();
    detected_children.push(boundary_row(
        "Maximum Canonical Address",
        u64::MAX,
        "-",
        "Boundary",
        "Highest canonical virtual address.",
    ));
    let shared_page_start =
        kernel_start.wrapping_add(shared_slot_start.saturating_mul(quarter_slot));
    let shared_page_end = shared_page_start.saturating_add(0xFFF);
    detected_children.push(layout_leaf(
        "memlayout-detected-shared-page",
        vec![
            "Shared System Page".into(),
            format_layout_address(shared_page_start),
            format_layout_address(shared_page_end),
            format_layout_size(0x1000),
            "Read Only".into(),
            "KUSER_SHARED_DATA shared by kernel and user mode.".into(),
        ],
    ));
    if let Err(error) = crate::windows::system::desktop::enable_privilege("SeDebugPrivilege") {
        log::debug!("Failed to enable SeDebugPrivilege for pool enumeration: {error}");
    }
    let big_pool_result = system_big_pool_entries();
    let pool_tags_result = system_pool_tag_entries();
    match &big_pool_result {
        Ok(big_pool) => {
            let mut entries = Vec::new();
            let mut count = 0usize;
            let mut min_address = u64::MAX;
            let mut max_end = 0u64;
            let mut has_address = false;
            let mut total_allocated = 0u64;
            for entry in big_pool {
                let child_index = count + 1;
                count += 1;
                total_allocated = total_allocated.saturating_add(entry.size);
                let address = entry.address;
                if address != 0 && entry.size > 0 {
                    has_address = true;
                    min_address = min_address.min(address);
                    max_end = max_end.max(address.saturating_add(entry.size).saturating_sub(1));
                }
                let kind = if entry.nonpaged { "Nonpaged" } else { "Paged" };
                let access = if entry.nonpaged {
                    "Kernel Read/Write"
                } else {
                    "Kernel Read/Write, Pageable"
                };
                let (start, end) = if address != 0 && entry.size > 0 {
                    (
                        format_layout_address(address),
                        format_layout_address(address.saturating_add(entry.size).saturating_sub(1)),
                    )
                } else {
                    ("-".into(), "-".into())
                };
                let address_text = if address != 0 {
                    format_layout_address(address)
                } else {
                    "Unavailable".into()
                };
                entries.push(layout_leaf(
                        format!(
                            "memlayout-big-pool-entry-{}-{child_index}",
                            if entry.nonpaged { "nonpaged" } else { "paged" }
                        ),
                        vec![
                            format!("Big Pool #{} [{}]", child_index, entry.tag),
                            start,
                            end,
                            format_layout_size(entry.size),
                            access.into(),
                            format!(
                                "Pool tag: {}; type: {}; address: {}; size: {}; source: SystemBigPoolInformation.",
                                entry.tag,
                                kind,
                                address_text,
                                format_layout_size(entry.size)
                            ),
                        ],
                    ));
            }
            let span = if has_address {
                max_end.saturating_sub(min_address).saturating_add(1)
            } else {
                total_allocated
            };
            let start_text = if has_address {
                format_layout_address(min_address)
            } else {
                "-".into()
            };
            let end_text = if has_address {
                format_layout_address(max_end)
            } else {
                "-".into()
            };
            let access = "All pool types";
            let description = format!(
                "All {} entries returned by Windows are displayed without paged/nonpaged filtering. Total size: {}.",
                count,
                format_layout_size(span)
            );
            detected_children.push(layout_group(
                "memlayout-big-pool",
                vec![
                    "SystemBigPoolInformation".into(),
                    start_text,
                    end_text,
                    format_layout_size(span),
                    access.into(),
                    description,
                ],
                entries,
            ));
        }
        Err(status) => {
            detected_children.push(layout_group(
                "memlayout-big-pool",
                vec![
                    "SystemBigPoolInformation".into(),
                    "-".into(),
                    "-".into(),
                    "-".into(),
                    "Unavailable".into(),
                    format!(
                        "SystemBigPoolInformation query failed with NTSTATUS 0x{:08X}.",
                        *status as u32
                    ),
                ],
                Vec::new(),
            ));
        }
    }
    detected_children.push(layout_leaf(
        "memlayout-system-space-start",
        vec![
            "System Space Start".into(),
            format_layout_address(kernel_start),
            format_layout_address(kernel_start.saturating_add(0xFFF)),
            format_layout_size(0x1000),
            "Boundary".into(),
            "Actual kernel virtual-address boundary returned by the operating system.".into(),
        ],
    ));
    detected_children.push(boundary_row(
        "Highest User Address",
        highest_user,
        "-",
        "Boundary",
        "Highest user-mode virtual address reported by the operating system.",
    ));
    detected_children.push(pool_tag_group(
        "memlayout-nonpaged-pool",
        "Nonpaged Pool",
        "Kernel Read/Write",
        "Nonpaged pool information. Exact allocation and usage counters are reported per pool tag.",
        false,
        &pool_tags_result,
    ));
    detected_children.push(pool_tag_group(
        "memlayout-paged-pool",
        "Paged Pool",
        "Kernel Read/Write, Pageable",
        "Paged pool information. Exact allocation and usage counters are reported per pool tag.",
        true,
        &pool_tags_result,
    ));
    let kernel_space = u64::MAX.saturating_sub(kernel_start).saturating_add(1);
    let detected_root = layout_group(
        "memlayout-detected",
        vec![
            "Detected Runtime Layout".into(),
            format_layout_address(kernel_start),
            format_layout_address(u64::MAX),
            format_layout_size(kernel_space),
            "Kernel".into(),
            "Runtime boundaries and loaded kernel images detected on this system.".into(),
        ],
        detected_children,
    );
    let mut arch_children = Vec::new();
    for region in ARCHITECTURE_SLOTS {
        let size = region.length_quarter_slots.saturating_mul(quarter_slot);
        let start =
            kernel_start.wrapping_add(region.start_quarter_slots.saturating_mul(quarter_slot));
        let end = start.wrapping_add(size).wrapping_sub(1);
        arch_children.push(layout_leaf(
            region.name,
            vec![
                t!(region.name).to_string(),
                format_layout_address(start),
                format_layout_address(end),
                format_layout_size(size),
                t!(region.access).to_string(),
                t!(region.description).to_string(),
            ],
        ));
    }
    let architecture = layout_group(
        "memlayout-architecture",
        vec![
            "Architectural Kernel Layout".into(),
            format_layout_address(kernel_start),
            format_layout_address(u64::MAX),
            format_layout_size(kernel_space),
            "Reference".into(),
            "Major x64 address-space slots. Pool and PFN locations are randomized on modern Windows.".into(),
        ],
        arch_children,
    );
    vec![detected_root, architecture]
}
