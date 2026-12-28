use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TableColumnsConfig {
    pub order: Vec<String>,
    pub hidden: Vec<String>,
    pub widths: HashMap<String, f32>,
}

impl TableColumnsConfig {
    pub fn for_columns(ids: &[String]) -> Self {
        Self {
            order: ids.to_vec(),
            hidden: Vec::new(),
            widths: HashMap::new(),
        }
    }

    pub fn normalize(&mut self, ids: &[String]) {
        let known: HashMap<&str, usize> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| (id.as_str(), index))
            .collect();
        let mut hidden = Vec::new();
        let mut hidden_seen = HashSet::new();
        for id in &self.hidden {
            if known.contains_key(id.as_str()) && hidden_seen.insert(id.as_str()) {
                hidden.push(id.clone());
            }
        }
        let hidden_set: HashSet<&str> = hidden.iter().map(String::as_str).collect();
        let mut order = Vec::new();
        let mut order_seen = HashSet::new();
        let mut order_set = HashSet::new();
        for id in &self.order {
            if known.contains_key(id.as_str())
                && !hidden_set.contains(id.as_str())
                && order_seen.insert(id.as_str())
            {
                order_set.insert(id.as_str());
                order.push(id.clone());
            }
        }
        for id in ids {
            if !order_set.contains(id.as_str()) && !hidden_set.contains(id.as_str()) {
                order.push(id.clone());
            }
        }
        if order.is_empty() && !ids.is_empty() {
            let first = ids[0].as_str();
            hidden.retain(|id| id != first);
            order.push(first.to_owned());
        }
        hidden.sort_by_key(|id| known[id.as_str()]);
        self.widths.retain(|id, width| {
            known.contains_key(id.as_str()) && width.is_finite() && *width > 0.0
        });
        self.order = order;
        self.hidden = hidden;
    }

    pub fn visible_indices(&self, ids: &[String]) -> Vec<usize> {
        let sources: HashMap<&str, usize> = ids
            .iter()
            .enumerate()
            .map(|(index, id)| (id.as_str(), index))
            .collect();
        self.order
            .iter()
            .filter_map(|id| sources.get(id.as_str()).copied())
            .collect()
    }

    pub fn hide(&mut self, ids: &[String], id: &str) -> bool {
        if self.order.len() <= 1 || !self.order.iter().any(|item| item == id) {
            return false;
        }
        self.order.retain(|item| item != id);
        if !self.hidden.iter().any(|item| item == id) {
            self.hidden.push(id.to_owned());
        }
        self.normalize(ids);
        true
    }

    pub fn show(&mut self, id: &str) -> bool {
        let was_hidden = self.hidden.iter().any(|item| item == id);
        if !was_hidden && self.order.iter().any(|item| item == id) {
            return false;
        }
        self.hidden.retain(|item| item != id);
        if !self.order.iter().any(|item| item == id) {
            self.order.push(id.to_owned());
        }
        true
    }

    pub fn move_by(&mut self, id: &str, offset: isize) -> bool {
        let Some(index) = self.order.iter().position(|item| item == id) else {
            return false;
        };
        let target = index as isize + offset;
        if target < 0 || target >= self.order.len() as isize {
            return false;
        }
        let target = target as usize;
        self.order.swap(index, target);
        true
    }
}

pub fn fallback_column_ids(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("c{index}")).collect()
}

pub fn column_ids_for(layout_key: &str, count: usize) -> Vec<String> {
    if layout_key == "process" && count == crate::domain::process::PROC_COLUMN_IDS.len() {
        crate::domain::process::PROC_COLUMN_IDS
            .iter()
            .map(|id| (*id).to_owned())
            .collect()
    } else {
        fallback_column_ids(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> Vec<String> {
        ["a", "b", "c", "d"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn normalize_appends_missing_columns_and_drops_unknown_ids() {
        let mut config = TableColumnsConfig {
            order: vec!["b".into(), "old".into(), "b".into()],
            hidden: vec!["d".into(), "gone".into()],
            widths: HashMap::from([
                ("b".into(), 120.0),
                ("old".into(), 80.0),
                ("c".into(), 0.0),
                ("a".into(), f32::NAN),
            ]),
        };
        config.normalize(&ids());
        assert_eq!(config.order, vec!["b", "a", "c"]);
        assert_eq!(config.hidden, vec!["d"]);
        assert_eq!(config.widths, HashMap::from([("b".into(), 120.0)]));
        assert_eq!(config.visible_indices(&ids()), vec![1, 0, 2]);
    }

    #[test]
    fn hide_keeps_at_least_one_visible_column_and_show_appends_to_end() {
        let ids = ids();
        let mut config = TableColumnsConfig::for_columns(&ids);
        assert!(config.hide(&ids, "b"));
        assert_eq!(config.order, vec!["a", "c", "d"]);
        assert_eq!(config.hidden, vec!["b"]);
        assert!(config.hide(&ids, "a"));
        assert!(config.hide(&ids, "c"));
        assert!(!config.hide(&ids, "d"));
        assert_eq!(config.order, vec!["d"]);
        assert!(config.show("b"));
        assert_eq!(config.order, vec!["d", "b"]);
        assert_eq!(config.hidden, vec!["a", "c"]);
    }

    #[test]
    fn move_by_reorders_only_visible_columns_and_stops_at_bounds() {
        let ids = ids();
        let mut config = TableColumnsConfig::for_columns(&ids);
        assert!(config.hide(&ids, "c"));
        assert!(config.move_by("b", -1));
        assert_eq!(config.order, vec!["b", "a", "d"]);
        assert!(config.move_by("d", -1));
        assert_eq!(config.order, vec!["b", "d", "a"]);
        assert!(!config.move_by("b", -1));
        assert!(!config.move_by("a", 1));
    }

    #[test]
    fn normalize_restores_a_visible_column_when_all_columns_are_hidden() {
        let ids = ids();
        let mut config = TableColumnsConfig {
            order: Vec::new(),
            hidden: ids.clone(),
            widths: HashMap::new(),
        };
        config.normalize(&ids);
        assert_eq!(config.order, vec!["a"]);
        assert_eq!(config.hidden, vec!["b", "c", "d"]);
    }
}
