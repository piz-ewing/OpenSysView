use std::collections::HashSet;

use cpui::Bitmap;

use crate::domain::common::{WildcardMatcher, sort_compare};
use crate::domain::signature;

#[derive(Clone)]
pub struct ProcessNode {
    pub create_time: Option<u64>,
    pub cpu: String,
    pub name: String,
    /// 32 位进程（运行在 WOW64 下）在进程列表名称后显示 ` *32`。
    pub is_wow64: bool,
    pub pid: String,
    pub ppid: String,
    pub mem: String,
    pub disk_r: String,
    pub disk_w: String,
    pub tcp_sent_rate: String,
    pub tcp_received_rate: String,
    pub tcp_sent_total: String,
    pub tcp_received_total: String,
    pub il: String,
    pub path: String,
    pub session: String,
    pub user: String,
    pub command_line: String,
    pub description: String,
    pub company: String,
    pub version: String,
    pub start_time: String,
    pub suspended: bool,
    pub signature: Option<signature::SignatureResult>,
    pub icon: Option<Bitmap>,
    pub children: Vec<ProcessNode>,
}

pub const PROC_COL_NAME: usize = 0;
#[cfg(test)]
pub const PROC_COL_BITNESS: usize = 12;
pub const PROC_COL_PATH: usize = 13;
pub const PROC_COL_SIGNATURE: usize = 17;
#[cfg(test)]
pub const PROC_COL_SIGNER: usize = 18;
pub const PROC_COL_COMPANY: usize = 19;
#[cfg(test)]
pub const PROC_COL_VERSION: usize = 21;
pub const PROC_COLUMN_COUNT: usize = 22;
pub const PROC_COLUMN_IDS: [&str; PROC_COLUMN_COUNT] = [
    "name",
    "pid",
    "ppid",
    "cpu",
    "memory",
    "upload_rate",
    "download_rate",
    "upload_total",
    "download_total",
    "disk_read",
    "disk_write",
    "integrity",
    "bitness",
    "path",
    "session_user",
    "command_line",
    "description",
    "signature_status",
    "signer",
    "company",
    "start_time",
    "version",
];

pub fn find_process_by_pid(nodes: &[ProcessNode], pid: u32) -> Option<&ProcessNode> {
    for node in nodes {
        if node.pid.parse::<u32>().ok() == Some(pid) {
            return Some(node);
        }
        if let Some(found) = find_process_by_pid(&node.children, pid) {
            return Some(found);
        }
    }
    None
}

pub fn collect_process_instances(nodes: &[ProcessNode], out: &mut HashSet<(u32, Option<u64>)>) {
    for node in nodes {
        if let Ok(pid) = node.pid.parse::<u32>() {
            out.insert((pid, node.create_time));
        }
        collect_process_instances(&node.children, out);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSignatureTarget {
    pub pid: u32,
    pub create_time: Option<u64>,
    pub path: String,
}

pub fn collect_signature_targets(nodes: &[ProcessNode], out: &mut Vec<ProcessSignatureTarget>) {
    for node in nodes {
        let path = node.path.trim();
        if let Ok(pid) = node.pid.parse::<u32>()
            && !path.is_empty()
            && path != "-"
        {
            out.push(ProcessSignatureTarget {
                pid,
                create_time: node.create_time,
                path: path.to_owned(),
            });
        }
        collect_signature_targets(&node.children, out);
    }
}

pub fn apply_signatures(
    nodes: &mut [ProcessNode],
    overrides: &std::collections::HashMap<u32, (Option<u64>, signature::SignatureResult)>,
) {
    for node in nodes {
        node.signature = node
            .pid
            .parse::<u32>()
            .ok()
            .and_then(|pid| overrides.get(&pid))
            .filter(|(create_time, _)| *create_time == node.create_time)
            .map(|(_, result)| result.clone());
        apply_signatures(&mut node.children, overrides);
    }
}

impl ProcessNode {
    /// 克隆节点自身字段但不复制子树，供树过滤/生命周期扁平化避免递归深拷贝。
    pub fn clone_without_children(&self) -> Self {
        Self {
            create_time: self.create_time,
            cpu: self.cpu.clone(),
            name: self.name.clone(),
            is_wow64: self.is_wow64,
            pid: self.pid.clone(),
            ppid: self.ppid.clone(),
            mem: self.mem.clone(),
            disk_r: self.disk_r.clone(),
            disk_w: self.disk_w.clone(),
            tcp_sent_rate: self.tcp_sent_rate.clone(),
            tcp_received_rate: self.tcp_received_rate.clone(),
            tcp_sent_total: self.tcp_sent_total.clone(),
            tcp_received_total: self.tcp_received_total.clone(),
            il: self.il.clone(),
            path: self.path.clone(),
            session: self.session.clone(),
            user: self.user.clone(),
            command_line: self.command_line.clone(),
            description: self.description.clone(),
            company: self.company.clone(),
            version: self.version.clone(),
            start_time: self.start_time.clone(),
            suspended: self.suspended,
            signature: self.signature.clone(),
            icon: self.icon.clone(),
            children: Vec::new(),
        }
    }

    pub fn id(&self) -> String {
        match self.create_time {
            Some(time) => format!("{}:{}:{time}", self.name, self.pid),
            None => format!("{}:{}", self.name, self.pid),
        }
    }

    pub fn cells_of(&self) -> Vec<String> {
        vec![
            self.name.clone(),
            self.pid.clone(),
            self.ppid.clone(),
            self.cpu.clone(),
            self.mem.clone(),
            self.tcp_sent_rate.clone(),
            self.tcp_received_rate.clone(),
            self.tcp_sent_total.clone(),
            self.tcp_received_total.clone(),
            self.disk_r.clone(),
            self.disk_w.clone(),
            self.il.clone(),
            if self.is_wow64 { "32" } else { "64" }.into(),
            self.path.clone(),
            self.session_user(),
            self.command_line.clone(),
            self.description.clone(),
            self.signature
                .as_ref()
                .map(|result| result.status.label_zh().to_owned())
                .unwrap_or_else(|| "-".into()),
            self.signature
                .as_ref()
                .and_then(|result| result.signer.as_deref())
                .filter(|signer| !signer.trim().is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| "-".into()),
            self.company.clone(),
            self.start_time.clone(),
            self.version.clone(),
        ]
    }

    fn session_user(&self) -> String {
        let short_user = self
            .user
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .trim();
        let has_user = !short_user.is_empty() && short_user != "-";
        let has_session = !self.session.is_empty() && self.session != "-";
        match (has_session, has_user) {
            (true, true) => format!("{}-{short_user}", self.session),
            (true, false) => self.session.clone(),
            (false, true) => short_user.to_owned(),
            (false, false) => "-".into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowHighlight {
    None,
    New,
    Exited,
    Current,
    Suspended,
    NonMicrosoft,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessViewKey {
    pub processes_revision: u64,
    pub expanded_revision: u64,
    pub query: String,
    pub filter_type: usize,
    pub regex: bool,
    pub tree: bool,
    pub hide_system: bool,
    pub sort: Option<(usize, i8)>,
    pub exited: bool,
}

pub struct ProcessView {
    pub rows: Vec<ProcRow>,
    /// 与 `rows` 对齐的静态基础高亮；生命周期高亮每帧在其上覆盖。
    pub base_highlights: Vec<RowHighlight>,
}

#[derive(Clone)]
pub struct ProcRow {
    pub id: String,
    pub cells: Vec<String>,
    pub depth: usize,
    pub icon: Option<Bitmap>,
    pub has_children: bool,
    pub expanded: bool,
    pub pid: u32,
    pub name: String,
    pub suspended: bool,
    pub signature_status: Option<signature::SignatureStatus>,
    pub highlight: RowHighlight,
}

struct ProcessMatcher {
    inner: WildcardMatcher,
}

impl ProcessMatcher {
    fn new(query: &str, wildcard: bool) -> Self {
        Self {
            inner: WildcardMatcher::new(query, wildcard),
        }
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn matches(&self, node: &ProcessNode, filter_type: usize) -> bool {
        if self.inner.is_empty() {
            return true;
        }
        let mut cells = node.cells_of();
        if self.inner.matches_cells(&cells, filter_type) {
            return true;
        }
        let Some(status) = node.signature.as_ref().map(|result| result.status) else {
            return false;
        };
        if filter_type != 0 && filter_type != PROC_COL_SIGNATURE + 1 {
            return false;
        }
        cells[PROC_COL_SIGNATURE] = crate::messages::tr(status.label_zh()).into_owned();
        self.inner.matches_cells(&cells, filter_type)
    }
}

fn row_of(node: &ProcessNode, depth: usize, has_children: bool, expanded: bool) -> ProcRow {
    ProcRow {
        id: node.id(),
        cells: node.cells_of(),
        depth,
        icon: node.icon.clone(),
        has_children,
        expanded,
        pid: node.pid.parse::<u32>().unwrap_or(0),
        name: node.name.clone(),
        suspended: node.suspended,
        signature_status: node.signature.as_ref().map(|result| result.status),
        highlight: RowHighlight::None,
    }
}

fn collect_flat(
    nodes: &[ProcessNode],
    expanded: &HashSet<String>,
    depth: usize,
    out: &mut Vec<ProcRow>,
) {
    for node in nodes {
        let id = node.id();
        let has_children = !node.children.is_empty();
        let is_expanded = has_children && expanded.contains(&id);
        out.push(row_of(node, depth, has_children, is_expanded));
        if is_expanded {
            collect_flat(&node.children, expanded, depth + 1, out);
        }
    }
}

fn filter_tree(
    nodes: &[ProcessNode],
    matcher: &ProcessMatcher,
    filter_type: usize,
) -> Vec<ProcessNode> {
    let mut out = Vec::new();
    for node in nodes {
        let kids = filter_tree(&node.children, matcher, filter_type);
        if matcher.matches(node, filter_type) || !kids.is_empty() {
            let mut cloned = node.clone_without_children();
            cloned.children = kids;
            out.push(cloned);
        }
    }
    out
}

fn collect_all_flat(nodes: &[ProcessNode], out: &mut Vec<ProcRow>) {
    for node in nodes {
        out.push(row_of(node, 0, false, false));
        collect_all_flat(&node.children, out);
    }
}

fn flat_matches(
    nodes: &[ProcessNode],
    matcher: &ProcessMatcher,
    filter_type: usize,
    out: &mut Vec<ProcRow>,
) {
    for node in nodes {
        if matcher.matches(node, filter_type) {
            out.push(row_of(node, 0, false, false));
        }
        flat_matches(&node.children, matcher, filter_type, out);
    }
}

pub fn without_system_processes(nodes: &[ProcessNode]) -> Vec<ProcessNode> {
    let mut out = Vec::new();
    for node in nodes {
        let mut children = without_system_processes(&node.children);
        if is_system_or_host_process(node) {
            out.append(&mut children);
        } else {
            let mut clone = node.clone_without_children();
            clone.children = children;
            out.push(clone);
        }
    }
    out
}

fn is_system_or_host_process(node: &ProcessNode) -> bool {
    let pid = node.pid.parse::<u32>().unwrap_or(0);
    if pid <= 4 {
        return true;
    }
    let path = node.path.trim();
    if path.is_empty() || path == "-" {
        return true;
    }
    node.company
        .trim()
        .to_ascii_lowercase()
        .contains("microsoft")
}

/// Tree projection: when no filter text is present the process tree is always
/// shown with its collapse state, regardless of the "include process tree"
/// option (matching the old OpenSysView behavior). With a filter, the option
/// chooses between the filtered tree (ancestors kept) and a flat match list.
pub fn visible_rows(
    tree: &[ProcessNode],
    expanded: &HashSet<String>,
    query: &str,
    filter_type: usize,
    regex: bool,
    tree_mode: bool,
) -> Vec<ProcRow> {
    let mut out = Vec::new();
    let matcher = ProcessMatcher::new(query, regex);
    if matcher.is_empty() {
        collect_flat(tree, expanded, 0, &mut out);
        return out;
    }
    if tree_mode {
        let filtered = filter_tree(tree, &matcher, filter_type);
        collect_flat(&filtered, expanded, 0, &mut out);
    } else {
        flat_matches(tree, &matcher, filter_type, &mut out);
    }
    out
}

/// Flat (平铺) rows used while the process table is sorted: the filtered tree
/// is flattened ignoring collapse and tree depth, then sorted by column.
pub fn sorted_rows(
    tree: &[ProcessNode],
    query: &str,
    filter_type: usize,
    regex: bool,
    tree_mode: bool,
    sort: (usize, i8),
) -> Vec<ProcRow> {
    let matcher = ProcessMatcher::new(query, regex);
    let mut nodes: Vec<ProcRow> = Vec::new();
    if matcher.is_empty() {
        collect_all_flat(tree, &mut nodes);
    } else if tree_mode {
        let filtered = filter_tree(tree, &matcher, filter_type);
        collect_all_flat(&filtered, &mut nodes);
    } else {
        flat_matches(tree, &matcher, filter_type, &mut nodes);
    }
    let (col, dir) = sort;
    nodes.sort_by(|a, b| {
        let sa = a.cells.get(col).map(String::as_str).unwrap_or("");
        let sb = b.cells.get(col).map(String::as_str).unwrap_or("");
        sort_compare(sa, sb, dir)
    });
    nodes
}

/// 将树中所有父节点的 id 收集到 `out`（用于全部展开）。
pub fn collect_parent_ids(nodes: &[ProcessNode], out: &mut HashSet<String>) {
    for node in nodes {
        if !node.children.is_empty() {
            out.insert(node.id());
            collect_parent_ids(&node.children, out);
        }
    }
}

/// 收集当前树中所有父节点 id，用于记录已经默认展开过的节点。
pub fn parent_ids(nodes: &[ProcessNode]) -> Vec<String> {
    let mut out = Vec::new();
    fn walk(nodes: &[ProcessNode], out: &mut Vec<String>) {
        for node in nodes {
            if !node.children.is_empty() {
                out.push(node.id());
                walk(&node.children, out);
            }
        }
    }
    walk(nodes, &mut out);
    out
}

/// 返回指定 PID 的全部后代 PID（子进程优先，用于结束进程树）。
pub fn descendant_pids(nodes: &[ProcessNode], pid: u32) -> Vec<u32> {
    fn find(nodes: &[ProcessNode], pid: u32) -> Option<&ProcessNode> {
        for node in nodes {
            if node.pid.parse::<u32>().ok() == Some(pid) {
                return Some(node);
            }
            if let Some(found) = find(&node.children, pid) {
                return Some(found);
            }
        }
        None
    }

    fn collect(node: &ProcessNode, out: &mut Vec<u32>) {
        for child in &node.children {
            collect(child, out);
            if let Ok(child_pid) = child.pid.parse::<u32>() {
                out.push(child_pid);
            }
        }
    }

    let mut out = Vec::new();
    if let Some(node) = find(nodes, pid) {
        collect(node, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ProcessNode {
        ProcessNode {
            create_time: Some(1),
            cpu: "1.5%".into(),
            name: "demo.exe".into(),
            is_wow64: false,
            pid: "1234".into(),
            ppid: "100".into(),
            mem: "2 MB".into(),
            disk_r: "3 KB".into(),
            disk_w: "4 KB".into(),
            tcp_sent_rate: "5 B/s".into(),
            tcp_received_rate: "6 B/s".into(),
            tcp_sent_total: "7 KB".into(),
            tcp_received_total: "8 KB".into(),
            il: "Medium".into(),
            path: "C:\\Tools\\demo.exe".into(),
            session: "1".into(),
            user: "PC\\Alice".into(),
            command_line: "\"demo.exe\" --flag".into(),
            description: "Sample helper".into(),
            company: "Acme Corp".into(),
            version: "1.2.3.4".into(),
            start_time: "2026/01/02 03:04:05".into(),
            suspended: false,
            signature: None,
            icon: None,
            children: Vec::new(),
        }
    }

    #[test]
    fn filter_all_matches_every_column() {
        let node = sample();
        for (index, cell) in node.cells_of().iter().enumerate() {
            if cell.trim().is_empty() || cell == "-" {
                continue;
            }
            assert!(
                ProcessMatcher::new(cell, false).matches(&node, 0),
                "all-column filter missed column {index}: {cell}"
            );
        }
        assert!(ProcessMatcher::new("acme", false).matches(&node, 0));
        assert!(ProcessMatcher::new("sample", false).matches(&node, 0));
        assert!(ProcessMatcher::new("alice", false).matches(&node, 0));
    }

    #[test]
    fn wow64_uses_dedicated_bitness_column() {
        let mut node = sample();
        node.is_wow64 = true;
        assert_eq!(node.name, "demo.exe");
        let cells = node.cells_of();
        assert_eq!(cells[PROC_COL_NAME], "demo.exe");
        assert_eq!(cells[PROC_COL_BITNESS], "32");
        assert_eq!(sample().cells_of()[PROC_COL_BITNESS], "64");
        assert_eq!(node.id(), "demo.exe:1234:1");
        assert!(ProcessMatcher::new("demo.exe", true).matches(&node, 1));
        assert!(ProcessMatcher::new("32", false).matches(&node, PROC_COL_BITNESS + 1));
        assert!(!ProcessMatcher::new("demo.exe *32", true).matches(&node, 1));
    }

    #[test]
    fn signature_targets_include_children_with_known_paths() {
        let mut root = sample();
        root.path = r"C:\Tools\demo.exe".into();
        let mut child = sample();
        child.pid = "4321".into();
        child.path = " - ".into();
        let mut grandchild = sample();
        grandchild.pid = "5678".into();
        grandchild.path = r"C:\Tools\helper.exe".into();
        child.children.push(grandchild);
        root.children.push(child);
        let mut targets = Vec::new();
        collect_signature_targets(&[root], &mut targets);
        assert_eq!(
            targets,
            vec![
                ProcessSignatureTarget {
                    pid: 1234,
                    create_time: Some(1),
                    path: r"C:\Tools\demo.exe".into(),
                },
                ProcessSignatureTarget {
                    pid: 5678,
                    create_time: Some(1),
                    path: r"C:\Tools\helper.exe".into(),
                },
            ]
        );
    }

    #[test]
    fn signature_overrides_match_pid_and_creation_time() {
        let mut node = sample();
        node.create_time = Some(100);
        let mut nodes = vec![node];
        let mut overrides = std::collections::HashMap::new();
        overrides.insert(
            1234,
            (
                Some(100),
                signature::SignatureResult::valid(Some("Acme Corp".into())),
            ),
        );
        apply_signatures(&mut nodes, &overrides);
        assert_eq!(
            nodes[0].signature.as_ref().map(|result| result.status),
            Some(signature::SignatureStatus::Valid)
        );

        let mut stale_node = sample();
        stale_node.create_time = Some(101);
        let mut stale = vec![stale_node];
        apply_signatures(&mut stale, &overrides);
        assert!(stale[0].signature.is_none());
    }

    #[test]
    fn signature_status_uses_its_own_column() {
        let mut node = sample();
        node.signature = Some(signature::SignatureResult::valid(Some("Acme Corp".into())));
        let cells = node.cells_of();
        assert_eq!(cells[PROC_COL_SIGNATURE], "有效");
        assert_eq!(cells[PROC_COL_SIGNER], "Acme Corp");
        assert_eq!(cells[1], "1234");
        assert_eq!(cells[PROC_COL_PATH], "C:\\Tools\\demo.exe");
        assert_eq!(cells[PROC_COL_VERSION], "1.2.3.4");
        assert_eq!(cells.len(), PROC_COLUMN_COUNT);
    }

    #[test]
    fn filter_specific_column_uses_column_index_plus_one() {
        let node = sample();
        let cells = node.cells_of();
        let company_col = cells.iter().position(|c| c == "Acme Corp").unwrap();
        assert!(ProcessMatcher::new("acme", false).matches(&node, company_col + 1));
        assert!(!ProcessMatcher::new("acme", false).matches(&node, 1));
        let pid_col = cells.iter().position(|c| c == "1234").unwrap();
        assert!(ProcessMatcher::new("1234", false).matches(&node, pid_col + 1));
        assert!(!ProcessMatcher::new("1234", false).matches(&node, 1));
    }
}
