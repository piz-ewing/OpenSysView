use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Col {
    #[serde(default)]
    pub t: String,
    #[serde(default)]
    pub w: f32,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct TreeNode {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub cells: Vec<String>,
    #[serde(default)]
    pub children: Option<Vec<TreeNode>>,
    #[serde(default, rename = "rowClass")]
    pub row_class: Option<String>,
    #[serde(default)]
    pub check: Option<bool>,
    #[serde(skip)]
    pub resource: Option<crate::domain::scanner::ResourceNodeMeta>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TableDef {
    #[serde(default)]
    pub menu: Option<String>,
    #[serde(default)]
    pub cols: Vec<Col>,
    #[serde(default)]
    pub rows: Vec<Vec<String>>,
    #[serde(skip)]
    pub row_keys: Vec<String>,
    #[serde(default, rename = "treeNodes")]
    pub tree_nodes: Option<Vec<TreeNode>>,
    #[serde(default, rename = "hideHeader")]
    pub hide_header: bool,
    #[serde(default, rename = "treeIndent")]
    pub tree_indent: f32,
    #[serde(default, rename = "gridTable")]
    pub grid_table: bool,
    #[serde(skip)]
    pub version: u64,
    #[serde(default, rename = "monoCols")]
    pub mono_cols: Vec<usize>,
    #[serde(default, rename = "iconCol")]
    pub icon_col: Option<usize>,
    #[serde(default, rename = "rowIcons")]
    pub row_icons: Value,
    #[serde(default)]
    pub striped: bool,
    #[serde(default, rename = "checkCol")]
    pub check_col: Option<usize>,
    #[serde(default, rename = "rowClass")]
    pub row_class: Option<Value>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TabDef {
    #[serde(default)]
    pub tab: String,
    #[serde(default)]
    pub label: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct TableHost {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub menu: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NorthPane {
    #[serde(default)]
    pub tab: String,
    #[serde(default)]
    pub tables: Arc<Vec<TableHost>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct WestPane {
    #[serde(default)]
    pub tab: String,
    #[serde(default)]
    pub north_tabs: Arc<Vec<TabDef>>,
    #[serde(default)]
    pub north: Arc<Vec<NorthPane>>,
    #[serde(default)]
    pub tables: Arc<Vec<TableHost>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PageLayout {
    #[serde(default)]
    pub west_tabs: Arc<Vec<TabDef>>,
    #[serde(default)]
    pub west_panes: Arc<Vec<WestPane>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScannerPane {
    #[serde(default)]
    pub tab: String,
    #[serde(default)]
    pub tables: Arc<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScannerType {
    #[serde(default)]
    pub left: Arc<Vec<TabDef>>,
    #[serde(default)]
    pub panes: Arc<Vec<ScannerPane>>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScannerSpec {
    #[serde(default)]
    pub top: Arc<Vec<TabDef>>,
    #[serde(default)]
    pub types: HashMap<String, ScannerType>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct LayoutSpec {
    #[serde(default)]
    pub kernel: PageLayout,
    #[serde(default)]
    pub coderkit: PageLayout,
    #[serde(default)]
    pub utilities: PageLayout,
    #[serde(default)]
    pub reverse: PageLayout,
    #[serde(default, rename = "scanner_struct")]
    pub scanner: ScannerSpec,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ReverseGrid {
    #[serde(default)]
    pub rows: Vec<Vec<Option<Vec<String>>>>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Extras {
    #[serde(default, rename = "reverse_grids")]
    pub reverse_grids: HashMap<String, ReverseGrid>,
    #[serde(default, rename = "CK_NTSTATUS")]
    pub ck_ntstatus: Arc<Vec<Vec<String>>>,
    #[serde(default, rename = "CK_MSGID")]
    pub ck_msgid: Arc<Vec<Vec<String>>>,
    #[serde(default, rename = "CK_ACCESS_FLAGS")]
    pub ck_access_flags: HashMap<String, Vec<(String, u64)>>,
    #[serde(default, rename = "CTX")]
    pub ctx: HashMap<String, Vec<Value>>,
}

/// 嵌入的 extras.json 全局解析结果；UI 与 MCP 共享，避免重复解析和类型漂移。
pub fn embedded_extras() -> &'static Extras {
    static EXTRAS: OnceLock<Extras> = OnceLock::new();
    EXTRAS.get_or_init(|| {
        serde_json::from_str(include_str!("../assets/data/extras.json"))
            .expect("embedded asset assets/data/extras.json must be valid")
    })
}

pub struct Data {
    pub tables: HashMap<String, Arc<TableDef>>,
    pub static_tables: HashMap<String, String>,
    pub layout: LayoutSpec,
    pub menus: Arc<Vec<Value>>,
    pub toolbar: Arc<Vec<Value>>,
    pub extras: &'static Extras,
    pub defaults: &'static crate::services::defaults::Defaults,
    pub tool_repo: crate::domain::toolrepo::ToolRepo,
}

impl Data {
    pub fn load() -> Self {
        let raw_tables: HashMap<String, TableDef> =
            serde_json::from_str(include_str!("../assets/data/tables.json"))
                .expect("embedded asset assets/data/tables.json must be valid");
        let mut tables: HashMap<String, Arc<TableDef>> = raw_tables
            .into_iter()
            .map(|(key, def)| (key, Arc::new(def)))
            .collect();
        let static_tables = serde_json::from_str(include_str!("../assets/data/static_tables.json"))
            .expect("embedded asset assets/data/static_tables.json must be valid");
        let layout = serde_json::from_str(include_str!("../assets/data/layout.json"))
            .expect("embedded asset assets/data/layout.json must be valid");
        let menus = Arc::new(
            serde_json::from_str(include_str!("../assets/data/menus.json"))
                .expect("embedded asset assets/data/menus.json must be valid"),
        );
        let toolbar = Arc::new(
            serde_json::from_str(include_str!("../assets/data/toolbar.json"))
                .expect("embedded asset assets/data/toolbar.json must be valid"),
        );
        let extras = embedded_extras();
        let defaults = crate::services::defaults::load();
        let tool_repo = crate::domain::toolrepo::ToolRepo::embedded().clone();
        if let Some(table) = tables.get_mut("monEtw") {
            let def = Arc::make_mut(table);
            if def.icon_col.is_none() {
                def.icon_col = Some(4);
            }
        }
        if !tables.contains_key("modSearch") {
            let cols = vec![
                Col {
                    t: "进程 ID".into(),
                    w: 90.0,
                },
                Col {
                    t: "进程".into(),
                    w: 140.0,
                },
                Col {
                    t: "类型".into(),
                    w: 110.0,
                },
                Col {
                    t: "名称".into(),
                    w: 250.0,
                },
                Col {
                    t: "值/基址".into(),
                    w: 150.0,
                },
                Col {
                    t: "详情".into(),
                    w: 400.0,
                },
            ];
            tables.insert(
                "modSearch".into(),
                Arc::new(TableDef {
                    menu: Some("mod_search".into()),
                    cols,
                    rows: Vec::new(),
                    mono_cols: vec![4],
                    ..Default::default()
                }),
            );
        }
        Self {
            tables,
            static_tables,
            layout,
            menus,
            toolbar,
            extras,
            defaults,
            tool_repo,
        }
    }

    pub fn table_mut(&mut self, key: &str) -> Option<&mut TableDef> {
        self.tables.get_mut(key).map(|table| {
            let def = Arc::make_mut(table);
            def.version = def.version.wrapping_add(1);
            def
        })
    }

    /// 只更新行数据、不改变排序/过滤缓存版本；用于按行键维护相对稳定顺序的实时表。
    pub fn table_mut_keep_version(&mut self, key: &str) -> Option<&mut TableDef> {
        self.tables.get_mut(key).map(Arc::make_mut)
    }

    pub fn table_key_for(&self, host: &str) -> Option<&str> {
        self.static_tables.get(host).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_assets_parse() {
        let data = super::Data::load();
        assert!(!data.tables.is_empty());
        assert_eq!(data.table_key_for("win-modsearch"), Some("modSearch"));
        assert!(data.defaults.version > 0);
        assert!(!data.defaults.collect_tree.is_empty());
        let repo = crate::domain::toolrepo::ToolRepo::embedded();
        assert!(!repo.tools.is_empty());
    }
}
