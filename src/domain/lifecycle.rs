//! 进程生命周期跟踪：新进程 / 退出进程高亮时长与退出保留策略。
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::domain::process::{ProcessNode, RowHighlight};

pub const NEW_HIGHLIGHT_DURATION: Duration = Duration::from_secs(3);
pub const EXIT_HIGHLIGHT_DURATION: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
enum Phase {
    Active { new_until: Option<Instant> },
    Exited { remove_at: Option<Instant> },
}

struct Entry {
    node: ProcessNode,
    phase: Phase,
}

impl Entry {
    fn active(&self) -> bool {
        matches!(self.phase, Phase::Active { .. })
    }
}

pub struct ProcessLifecycle {
    baseline_done: bool,
    keep_exited: bool,
    new_hold: Duration,
    exit_hold: Duration,
    entries: HashMap<String, Entry>,
}

impl Default for ProcessLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessLifecycle {
    pub fn new() -> Self {
        Self {
            baseline_done: false,
            keep_exited: false,
            new_hold: NEW_HIGHLIGHT_DURATION,
            exit_hold: EXIT_HIGHLIGHT_DURATION,
            entries: HashMap::new(),
        }
    }

    /// Adjusts how long newly seen and exited rows stay highlighted. The app keeps both at
    /// least a couple of refresh cycles so fast churn does not strobe.
    pub fn set_hold_times(&mut self, new_hold: Duration, exit_hold: Duration) {
        self.new_hold = new_hold;
        self.exit_hold = exit_hold;
    }

    /// 同步“显示已退出进程”开关；关闭时从当前时刻起给保留的退出记录一段移除倒计时。
    pub fn set_keep_exited(&mut self, keep: bool, now: Instant) {
        if self.keep_exited == keep {
            return;
        }
        self.keep_exited = keep;
        for entry in self.entries.values_mut() {
            if let Phase::Exited { remove_at } = &mut entry.phase {
                if keep {
                    *remove_at = None;
                } else if remove_at.is_none() {
                    *remove_at = Some(now + self.exit_hold);
                }
            }
        }
    }

    /// 使用新一轮进程快照更新生命周期状态。
    /// 首次快照只建立基线，不把已有进程标记为新进程。
    pub fn observe(&mut self, processes: &[ProcessNode], now: Instant) {
        self.tick(now);
        let mut current: HashMap<String, ProcessNode> = HashMap::new();
        flatten_nodes(processes, &mut current);
        if !self.baseline_done {
            self.baseline_done = true;
            for (id, node) in current {
                self.entries.insert(
                    id,
                    Entry {
                        node,
                        phase: Phase::Active { new_until: None },
                    },
                );
            }
            return;
        }
        for (id, entry) in self.entries.iter_mut() {
            if entry.active() && !current.contains_key(id) {
                entry.phase = Phase::Exited {
                    remove_at: if self.keep_exited {
                        None
                    } else {
                        Some(now + self.exit_hold)
                    },
                };
            }
        }
        for (id, node) in current {
            match self.entries.get_mut(&id) {
                Some(entry) if entry.active() => {
                    entry.node = node;
                }
                Some(entry) => {
                    // 同一实例标识再次出现：按新进程重新高亮。
                    entry.node = node;
                    entry.phase = Phase::Active {
                        new_until: Some(now + self.new_hold),
                    };
                }
                None => {
                    self.entries.insert(
                        id,
                        Entry {
                            node,
                            phase: Phase::Active {
                                new_until: Some(now + self.new_hold),
                            },
                        },
                    );
                }
            }
        }
    }

    /// 推进时间，清理到期的新进程高亮和退出记录；返回是否有退出记录被移除。
    pub fn tick(&mut self, now: Instant) -> bool {
        let mut expired = Vec::new();
        for (id, entry) in self.entries.iter_mut() {
            match &mut entry.phase {
                Phase::Active { new_until } => {
                    if new_until.is_some_and(|until| until <= now) {
                        *new_until = None;
                    }
                }
                Phase::Exited { remove_at } => {
                    if remove_at.is_some_and(|until| until <= now) {
                        expired.push(id.clone());
                    }
                }
            }
        }
        let changed = !expired.is_empty();
        for id in expired {
            self.entries.remove(&id);
        }
        changed
    }

    pub fn highlight(&self, id: &str, now: Instant) -> Option<RowHighlight> {
        match self.entries.get(id)?.phase {
            Phase::Exited { .. } => Some(RowHighlight::Exited),
            Phase::Active { new_until } if new_until.is_some_and(|until| until > now) => {
                Some(RowHighlight::New)
            }
            _ => None,
        }
    }

    /// 把仍保留的退出进程合并回展示树，并沿用它们退出前在兄弟节点中的位置。
    pub fn compose_tree(
        &self,
        live: Vec<ProcessNode>,
        previous: &[ProcessNode],
    ) -> Vec<ProcessNode> {
        let mut live_nodes: HashMap<String, ProcessNode> = HashMap::new();
        let mut live_parent: HashMap<String, Option<String>> = HashMap::new();
        let mut child_order: HashMap<Option<String>, Vec<String>> = HashMap::new();
        collect_tree(
            &live,
            None,
            &mut live_nodes,
            &mut live_parent,
            &mut child_order,
        );

        let mut old_parent: HashMap<String, Option<String>> = HashMap::new();
        let mut old_order: HashMap<Option<String>, Vec<String>> = HashMap::new();
        collect_tree(
            previous,
            None,
            &mut HashMap::new(),
            &mut old_parent,
            &mut old_order,
        );
        let mut old_index: HashMap<String, usize> = HashMap::new();
        for ids in old_order.values() {
            for (index, id) in ids.iter().enumerate() {
                old_index.entry(id.clone()).or_insert(index);
            }
        }

        let mut exit_nodes: HashMap<String, ProcessNode> = HashMap::new();
        for (id, entry) in &self.entries {
            if entry.active() {
                continue;
            }
            let node = entry.node.clone_without_children();
            exit_nodes.insert(id.clone(), node);
        }

        let mut exits_by_parent: HashMap<Option<String>, Vec<String>> = HashMap::new();
        for (id, node) in &exit_nodes {
            let parent = match old_parent.get(id) {
                Some(parent) => parent.clone().filter(|parent_id| {
                    live_nodes.contains_key(parent_id) || exit_nodes.contains_key(parent_id)
                }),
                None => fallback_parent(node, &live_nodes, &exit_nodes),
            };
            exits_by_parent.entry(parent).or_default().push(id.clone());
        }

        for (parent, mut exits) in exits_by_parent {
            exits.sort_by(|a, b| {
                old_index
                    .get(a)
                    .copied()
                    .unwrap_or(usize::MAX)
                    .cmp(&old_index.get(b).copied().unwrap_or(usize::MAX))
                    .then_with(|| a.cmp(b))
            });
            let ordered = child_order.entry(parent.clone()).or_default();
            let old_siblings = old_order.get(&parent);
            for id in exits {
                if ordered.contains(&id) {
                    continue;
                }
                let mut insert_at = None;
                if let Some(old_siblings) = old_siblings
                    && let Some(position) = old_siblings.iter().position(|sib| sib == &id)
                {
                    if let Some(index) = old_siblings[position + 1..]
                        .iter()
                        .find_map(|sib| ordered.iter().position(|item| item == sib))
                    {
                        insert_at = Some(index);
                    } else if let Some(index) = old_siblings[..position]
                        .iter()
                        .rev()
                        .find_map(|sib| ordered.iter().position(|item| item == sib))
                    {
                        insert_at = Some(index + 1);
                    }
                }
                match insert_at {
                    Some(index) => ordered.insert(index, id),
                    None => ordered.push(id),
                }
            }
        }

        let roots = child_order.get(&None).cloned().unwrap_or_default();
        let mut visiting = HashSet::new();
        let mut result: Vec<ProcessNode> = roots
            .iter()
            .filter_map(|id| {
                build_tree_node(
                    id,
                    &mut live_nodes,
                    &mut exit_nodes,
                    &child_order,
                    &mut visiting,
                )
            })
            .collect();
        // Safety net for any node whose parent relationship could not be resolved.
        loop {
            let id = live_nodes.keys().chain(exit_nodes.keys()).next().cloned();
            let Some(id) = id else { break };
            visiting.clear();
            if let Some(node) = build_tree_node(
                &id,
                &mut live_nodes,
                &mut exit_nodes,
                &child_order,
                &mut visiting,
            ) {
                result.push(node);
            } else {
                live_nodes.remove(&id);
                exit_nodes.remove(&id);
            }
        }
        result
    }

    /// 从已组合的展示树中移除已经过期的退出记录。
    pub fn retain_tree(&self, nodes: &mut Vec<ProcessNode>) -> bool {
        let mut changed = false;
        for node in nodes.iter_mut() {
            changed |= self.retain_tree(&mut node.children);
        }
        let before = nodes.len();
        nodes.retain(|node| self.entries.contains_key(&node.id()));
        changed || nodes.len() != before
    }

    /// 下一个需要重绘的到期时间。
    pub fn next_deadline(&self) -> Option<Instant> {
        self.entries
            .values()
            .filter_map(|entry| match entry.phase {
                Phase::Active { new_until } => new_until,
                Phase::Exited { remove_at } => remove_at,
            })
            .min()
    }
}

fn flatten_nodes(nodes: &[ProcessNode], out: &mut HashMap<String, ProcessNode>) {
    for node in nodes {
        let clone = node.clone_without_children();
        out.insert(node.id(), clone);
        flatten_nodes(&node.children, out);
    }
}

fn collect_tree(
    nodes: &[ProcessNode],
    parent: Option<String>,
    flat: &mut HashMap<String, ProcessNode>,
    parents: &mut HashMap<String, Option<String>>,
    order: &mut HashMap<Option<String>, Vec<String>>,
) {
    for node in nodes {
        let id = node.id();
        order.entry(parent.clone()).or_default().push(id.clone());
        parents.insert(id.clone(), parent.clone());
        let clone = node.clone_without_children();
        flat.insert(id.clone(), clone);
        collect_tree(&node.children, Some(id), flat, parents, order);
    }
}

fn fallback_parent(
    node: &ProcessNode,
    live_nodes: &HashMap<String, ProcessNode>,
    exit_nodes: &HashMap<String, ProcessNode>,
) -> Option<String> {
    live_nodes
        .iter()
        .chain(exit_nodes.iter())
        .find(|(id, candidate)| {
            candidate.pid == node.ppid.trim() && id.as_str() != node.id().as_str()
        })
        .map(|(id, _)| id.clone())
}

fn build_tree_node(
    id: &str,
    live_nodes: &mut HashMap<String, ProcessNode>,
    exit_nodes: &mut HashMap<String, ProcessNode>,
    order: &HashMap<Option<String>, Vec<String>>,
    visiting: &mut HashSet<String>,
) -> Option<ProcessNode> {
    if !visiting.insert(id.to_owned()) {
        return None;
    }
    let mut node = live_nodes.remove(id).or_else(|| exit_nodes.remove(id))?;
    if let Some(children) = order.get(&Some(id.to_owned())) {
        node.children = children
            .iter()
            .filter_map(|child| build_tree_node(child, live_nodes, exit_nodes, order, visiting))
            .collect();
    } else {
        node.children.clear();
    }
    visiting.remove(id);
    Some(node)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(name: &str, pid: &str, ppid: &str) -> ProcessNode {
        ProcessNode {
            suspended: false,
            create_time: Some(1),
            cpu: "-".into(),
            name: name.into(),
            is_wow64: false,
            pid: pid.into(),
            ppid: ppid.into(),
            mem: "-".into(),
            disk_r: "-".into(),
            disk_w: "-".into(),
            tcp_sent_rate: "-".into(),
            tcp_received_rate: "-".into(),
            tcp_sent_total: "-".into(),
            tcp_received_total: "-".into(),
            il: "-".into(),
            path: String::new(),
            session: "-".into(),
            user: "-".into(),
            command_line: "-".into(),
            description: "-".into(),
            company: "-".into(),
            start_time: "-".into(),
            icon: None,
            children: Vec::new(),
        }
    }

    #[test]
    fn new_process_highlights_for_one_second_after_baseline() {
        let t0 = Instant::now();
        let mut lifecycle = ProcessLifecycle::new();
        let base = node("System", "4", "0");
        lifecycle.observe(&[base.clone()], t0);
        assert_eq!(lifecycle.highlight(&base.id(), t0), None);

        let child = node("app.exe", "10", "4");
        let t1 = t0 + Duration::from_millis(500);
        lifecycle.observe(&[base.clone(), child.clone()], t1);
        assert_eq!(
            lifecycle.highlight(&child.id(), t1),
            Some(RowHighlight::New)
        );
        lifecycle.tick(t1 + NEW_HIGHLIGHT_DURATION);
        assert_eq!(lifecycle.highlight(&child.id(), t1), None);
    }

    #[test]
    fn exit_row_is_removed_after_one_second_unless_keep_exited() {
        let t0 = Instant::now();
        let mut lifecycle = ProcessLifecycle::new();
        let a = node("a.exe", "10", "4");
        let b = node("b.exe", "11", "4");
        lifecycle.observe(&[a.clone(), b.clone()], t0);

        let t1 = t0 + Duration::from_millis(200);
        lifecycle.observe(&[a.clone()], t1);
        assert_eq!(lifecycle.highlight(&b.id(), t1), Some(RowHighlight::Exited));
        lifecycle.tick(t1 + EXIT_HIGHLIGHT_DURATION - Duration::from_millis(1));
        assert_eq!(lifecycle.highlight(&b.id(), t1), Some(RowHighlight::Exited));
        lifecycle.tick(t1 + EXIT_HIGHLIGHT_DURATION);
        assert_eq!(lifecycle.highlight(&b.id(), t1), None);

        lifecycle.set_keep_exited(true, t1);
        let c = node("c.exe", "12", "4");
        let t2 = t1 + Duration::from_secs(2);
        lifecycle.observe(&[a.clone(), c.clone()], t2);
        lifecycle.observe(&[a.clone()], t2 + Duration::from_secs(1));
        lifecycle.tick(t2 + Duration::from_secs(30));
        assert_eq!(lifecycle.highlight(&c.id(), t2), Some(RowHighlight::Exited));

        let t3 = t2 + Duration::from_secs(40);
        lifecycle.set_keep_exited(false, t3);
        lifecycle.tick(t3 + EXIT_HIGHLIGHT_DURATION - Duration::from_millis(100));
        assert_eq!(lifecycle.highlight(&c.id(), t3), Some(RowHighlight::Exited));
        lifecycle.tick(t3 + EXIT_HIGHLIGHT_DURATION);
        assert_eq!(lifecycle.highlight(&c.id(), t3), None);
    }

    fn tree(parent: ProcessNode, children: Vec<ProcessNode>) -> ProcessNode {
        let mut node = parent;
        node.children = children;
        node
    }

    fn child_names(nodes: &[ProcessNode]) -> Vec<&str> {
        nodes.iter().map(|node| node.name.as_str()).collect()
    }

    #[test]
    fn compose_keeps_exited_child_in_previous_sibling_position() {
        let t0 = Instant::now();
        let mut lifecycle = ProcessLifecycle::new();
        let root = node("root", "4", "0");
        let a = node("a.exe", "10", "4");
        let b = node("b.exe", "11", "4");
        let c = node("c.exe", "12", "4");
        let initial = vec![tree(root.clone(), vec![a.clone(), b.clone(), c.clone()])];
        lifecycle.observe(&initial, t0);
        let previous = lifecycle.compose_tree(initial, &[]);

        let live = vec![tree(root, vec![a, c])];
        lifecycle.observe(&live, t0 + Duration::from_millis(100));
        let composed = lifecycle.compose_tree(live, &previous);
        assert_eq!(composed.len(), 1);
        assert_eq!(
            child_names(&composed[0].children),
            vec!["a.exe", "b.exe", "c.exe"]
        );
        assert!(composed[0].children[1].children.is_empty());
        assert_eq!(
            lifecycle.highlight(&composed[0].children[1].id(), t0),
            Some(RowHighlight::Exited)
        );
    }

    #[test]
    fn compose_keeps_exited_root_in_previous_root_position() {
        let t0 = Instant::now();
        let mut lifecycle = ProcessLifecycle::new();
        let a = node("a.exe", "10", "0");
        let b = node("b.exe", "11", "0");
        let c = node("c.exe", "12", "0");
        lifecycle.observe(&[a.clone(), b.clone(), c.clone()], t0);
        let previous = lifecycle.compose_tree(vec![a.clone(), b.clone(), c.clone()], &[]);

        let live = vec![a, c];
        lifecycle.observe(&live, t0 + Duration::from_millis(100));
        let composed = lifecycle.compose_tree(live, &previous);
        assert_eq!(child_names(&composed), vec!["a.exe", "b.exe", "c.exe"]);
    }
}
