//! cpui 表格之上的应用层扩展。
//!
//! 单元格选择、隐藏表头、cell 几何和菜单状态已由 cpui 原生提供；应用层仍保留：
//! - `fill_row_range`：树形列表的行拖拽范围选择
//! - `table_pane_def` 中的行拖拽锚点、焦点清理和空表菜单
//! - `scanner.rs::scan_headerless_table`：无表头列表的菜单与快捷键接入
//! - `process.rs::process_list_pane`：进程列表 Ctrl 多选接入
//!
//! 升级 cpui 时请优先检查这些标注为 `[OpenSysView cpui extension]` 的位置，
//! 并回归相关选择/菜单/滚动行为（参见 `docs/wiki/架构与开发对接指南.md`）。

use crate::app::FilterSelectionReturn;
use crate::messages::tr;
use crate::ui::toast::ToastMessage;
use cpui::t;
use cpui::{
    Color, FileDialog, Font, Key, Rect, Response, Shortcut, Sort, SortDirection, Style,
    TableColumn, Ui,
};
use serde_json::Value;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
use std::rc::Rc;

use crate::app::{App, PendingDialogAction};
use crate::data::{Col, TableDef, TreeNode};
use crate::domain::common::WildcardMatcher;
use crate::domain::process_details::DetailTable;
use crate::domain::validation::{ActionParams, action_independent_of_row, require_address_value};

use super::menu;
use crate::ui::windows::{
    DumpPeState, EditFirewallState, EditRouteState, EnvEditState, HandleAccessState, IoctlState,
    MemoryProtectState, WindowInfoState, WindowKind,
};
use crate::windows::kernel::driver_control::{GuiHookKind, KernelAction, NotifyAction};
use crate::windows::process::process_ops::{
    demangle_symbol, resume_thread, suspend_thread, terminate_thread,
};

mod actions;
mod columns;
mod filter_bar;
mod input;
mod menu_spec;
mod overlay;
/// 持久化列宽/排序/通配符勾选时使用的稳定键，动态进程属性表按标签页归类。
mod property_actions;
mod render;
#[cfg(test)]
mod system_filter_tests;

pub(crate) use columns::{TableColumnState, header_secondary_clicked, visible_column_sources};
pub(crate) use menu_spec::TableMenuContext;

fn system_module_columns(cols: &[Col]) -> Option<(usize, Option<usize>)> {
    let path_col = cols.iter().position(|col| {
        let title = col.t.trim().to_ascii_lowercase();
        title.contains("路径")
            || title.contains("模块")
            || title == "path"
            || title.contains("module")
    })?;
    let company_col = cols.iter().position(|col| {
        let title = col.t.trim().to_ascii_lowercase();
        title.contains("公司") || title.contains("company")
    });
    Some((path_col, company_col))
}

fn is_system_module_cells(cells: &[String], path_col: usize, company_col: Option<usize>) -> bool {
    // 表里有公司列时以公司为准：System32\drivers、Windows 系统目录等位置同样可能
    // 存放公司信息缺失的第三方/系统条目，不能仅凭路径判成系统模块。
    if let Some(company_col) = company_col {
        return cells
            .get(company_col)
            .map(|value| value.trim().to_ascii_lowercase().contains("microsoft"))
            .unwrap_or(false);
    }
    // 没有公司列（如网络接口、热键等表）只能按 Windows 路径判断。
    let path = cells
        .get(path_col)
        .map(|value| value.trim().replace('/', "\\").to_ascii_lowercase())
        .unwrap_or_default();
    !path.is_empty() && path != "-" && path.starts_with("c:\\windows\\")
}

fn gui_global_hook_filter(menu_key: &str, cols: &[Col]) -> Option<usize> {
    if menu_key != "k_guihook" {
        return None;
    }
    cols.iter().position(|col| col.t.trim() == "线程ID")
}

fn is_global_gui_hook_cells(cells: &[String], thread_col: usize) -> bool {
    let thread = cells.get(thread_col).map(String::as_str).unwrap_or("");
    parse_pid_cell(thread).unwrap_or(0) == 0
}

fn looks_like_file_path(value: &str) -> bool {
    let value = value.trim();
    value.contains(":\\") || value.starts_with("\\\\")
}

fn gui_hook_paths(kind: GuiHookKind, cells: &[String]) -> (String, String) {
    let cell = |index: usize| cells.get(index).map(|value| value.trim()).unwrap_or("");
    let (module_col, address_col, pid_col, path_col) = match kind {
        GuiHookKind::Message => (4, 3, 5, None),
        GuiHookKind::Event => (5, 4, 6, None),
        GuiHookKind::WindowTimer => (4, 3, 5, Some(7)),
    };
    let pid = parse_pid_cell(cell(pid_col)).unwrap_or(0);
    let mut module_path = cell(module_col).to_owned();
    if let Some(path_col) = path_col {
        let path = cell(path_col);
        if !looks_like_file_path(&module_path) && looks_like_file_path(path) {
            module_path = path.to_owned();
        }
    }
    if !looks_like_file_path(&module_path) && pid != 0 {
        let address = parse_hex_address(cell(address_col)).unwrap_or(0);
        if address >= 0x10000
            && let Some((_, path, _, _)) =
                crate::windows::process::process_details::module_containing_address(pid, address)
            && !path.is_empty()
        {
            module_path = path;
        }
    }
    let process_path = if pid != 0 {
        crate::windows::system::gui::process_path(pid)
    } else {
        String::new()
    };
    (module_path, process_path)
}

/// Horizontal cell padding used by cpui's table rows; matches cpui's table column gap.
pub(crate) const TABLE_HORIZONTAL_PADDING: f32 = 12.0;
pub(crate) const TABLE_COLUMN_GAP: f32 = 12.0;

/// 树形表格第一列的缩进上限：保证固定内容（展开箭头、图标、最小文本/省略号）
/// 仍能留在列宽内，避免 cpui 单元格内容溢出到后续列。
pub(crate) fn clamped_tree_indent(
    depth: usize,
    step: f32,
    cell_width: f32,
    fixed_content: f32,
) -> f32 {
    let max_indent = (cell_width - fixed_content).max(0.0);
    (depth as f32 * step).clamp(0.0, max_indent)
}

/// Estimate the table's horizontal content width from declared and resized column widths.
pub(crate) fn table_content_width(declared: impl Iterator<Item = f32>, widths: &[f32]) -> f32 {
    let mut count = 0usize;
    let mut total = 0.0f32;
    for (index, declared_width) in declared.enumerate() {
        count += 1;
        let resized = widths.get(index).copied().unwrap_or(-1.0);
        total += if resized >= 0.0 {
            resized
        } else {
            declared_width.max(30.0)
        };
    }
    total + TABLE_HORIZONTAL_PADDING * (count + 1) as f32
}

pub(crate) fn table_layout_key(host: &str) -> String {
    if let Some(rest) = host.strip_prefix("prop") {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits > 0 && rest[digits..].starts_with('-') {
            return format!("prop{}", &rest[digits..]);
        }
    }
    if let Some(rest) = host.strip_prefix("thread") {
        let digits = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digits > 0 && rest[digits..].starts_with('-') {
            if let Some((_, tab)) = rest[digits + 1..].rsplit_once('-') {
                return format!("thread-{tab}");
            }
        }
    }
    host.to_owned()
}

pub fn sort_dir(sort: Sort) -> i8 {
    match sort.direction {
        SortDirection::Ascending => 1,
        SortDirection::Descending => -1,
    }
}

pub use crate::domain::common::sort_compare;

fn prop_pid(host: &str) -> Option<u32> {
    host.strip_prefix("prop")?.split('-').next()?.parse().ok()
}

fn prop_host_tab(host: &str) -> Option<usize> {
    let rest = host.strip_prefix("prop")?;
    let (_, suffix) = rest.split_once('-')?;
    match suffix {
        "secgroups" | "secprivs" => Some(7),
        _ => suffix.parse().ok(),
    }
}

fn thread_pid(host: &str) -> Option<u32> {
    host.strip_prefix("thread")?.split('-').next()?.parse().ok()
}

fn thread_host(host: &str) -> Option<(u32, u32, usize)> {
    let rest = host.strip_prefix("thread")?;
    let mut parts = rest.split('-');
    let pid = parts.next()?.parse().ok()?;
    let tid = parts.next()?.parse().ok()?;
    let tab = parts.next()?.parse().ok()?;
    Some((pid, tid, tab))
}

fn parse_hex_address(value: &str) -> Option<u64> {
    crate::domain::common::parse_u64_prefixed_hex(value)
}

fn first_hex_address_in_text(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    for index in 0..bytes.len().saturating_sub(2) {
        let starts = bytes[index] == b'0' && (bytes[index + 1] == b'x' || bytes[index + 1] == b'X');
        if !starts
            || (index > 0 && (bytes[index - 1].is_ascii_alphanumeric() || bytes[index - 1] == b'_'))
        {
            continue;
        }
        let rest = &text[index + 2..];
        let length = rest
            .bytes()
            .take_while(|byte| byte.is_ascii_hexdigit())
            .count();
        if length > 0
            && let Ok(value) = u64::from_str_radix(&rest[..length], 16)
        {
            return Some(value);
        }
    }
    None
}

fn extract_file_path_from_text(text: &str) -> Option<String> {
    let text = text.trim().trim_matches('"');
    if text.starts_with("\\\\") && text.len() > 2 {
        return Some(
            text.trim_end_matches(|ch: char| matches!(ch, '.' | ',' | ';' | ')' | ' '))
                .to_owned(),
        );
    }
    let bytes = text.as_bytes();
    for index in 0..bytes.len().saturating_sub(2) {
        if bytes[index].is_ascii_alphabetic()
            && bytes[index + 1] == b':'
            && (bytes[index + 2] == b'\\' || bytes[index + 2] == b'/')
        {
            let candidate = &text[index..];
            let candidate = candidate
                .trim_end_matches(|ch: char| matches!(ch, '.' | ',' | ';' | ')' | ' '))
                .trim();
            if !candidate.is_empty() {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn cells_file_path(cells: &[String]) -> String {
    cells
        .iter()
        .find_map(|cell| extract_file_path_from_text(cell))
        .unwrap_or_default()
}

fn parse_pid_cell(value: &str) -> Option<u32> {
    let text = value.trim();
    if text.is_empty() || text == "-" {
        return None;
    }
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        return u32::from_str_radix(hex, 16).ok();
    }
    if let Ok(pid) = text.parse::<u32>() {
        return Some(pid);
    }
    let digits: String = text.chars().take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

/// 系统配色统一入口：按当前预设 / 主题推导解析后的单个语义颜色。
pub(crate) fn system_palette_color(
    settings: &crate::services::config::SettingsState,
    dark: bool,
    index: usize,
) -> Color {
    crate::ui::theme::system_palette::resolve_system_palette(settings, dark)
        .get(index)
        .copied()
        .unwrap_or(Color::hex(0xFFFFFF))
}

/// 行样式类可由空格分隔多个语义类，例如 `"row-yellow row-green-name"`。
pub(crate) fn row_class_has(class: Option<&str>, token: &str) -> bool {
    class.is_some_and(|class| class.split_whitespace().any(|part| part == token))
}

// [OpenSysView cpui extension] 树形列表的鼠标拖拽行范围选择。
fn fill_row_range(set: &mut BTreeSet<usize>, a: usize, b: usize) {
    set.clear();
    let (start, end) = if a <= b { (a, b) } else { (b, a) };
    set.extend(start..=end);
}

pub(crate) fn selection_over(base: Color, selection: Color) -> Color {
    let alpha = selection.a.clamp(0.0, 1.0);
    let mut color = base.mix(selection.alpha(1.0), alpha);
    color.a = 1.0;
    color
}

pub(crate) fn selection_cell_background(
    ui: &mut Ui<'_>,
    background: Color,
    connect_left: bool,
    connect_right: bool,
) {
    let half = TABLE_COLUMN_GAP / 2.0;
    ui.container(
        Style::row()
            .absolute()
            .left(if connect_left { -half } else { 0.0 })
            .right(if connect_right { -half } else { 0.0 })
            .top(0.0)
            .bottom(0.0)
            .bg(background),
    );
}

pub(crate) fn table_row_height(ui: &Ui<'_>, base: f32) -> f32 {
    let theme = ui.theme();
    let mut probe = theme.with_text_scale(1.0);
    probe.row_height = base;
    probe.with_text_scale(theme.text_scale).row_height
}

pub(crate) fn table_header_bottom(rect: Rect, row_height: f32) -> f32 {
    rect.y + row_height + 4.0
}

fn build_detail_nodes(
    rows: &[Vec<String>],
    depths: &[usize],
    classes: &[Option<String>],
    index: &mut usize,
    depth: usize,
) -> Vec<TreeNode> {
    let mut out = Vec::new();
    while *index < rows.len() {
        let row_depth = depths.get(*index).copied().unwrap_or(0);
        if row_depth < depth {
            break;
        }
        if row_depth > depth && depth > 0 {
            build_detail_nodes(rows, depths, classes, index, depth + 1);
            continue;
        }
        let current = *index;
        *index += 1;
        let children = if *index < rows.len() && depths.get(*index).copied().unwrap_or(0) > depth {
            build_detail_nodes(rows, depths, classes, index, depth + 1)
        } else {
            Vec::new()
        };
        out.push(TreeNode {
            id: Some(format!("detail-{current}")),
            icon: None,
            cells: rows[current].clone(),
            children: if children.is_empty() {
                None
            } else {
                Some(children)
            },
            row_class: classes.get(current).cloned().flatten(),
            check: None,
            resource: None,
        });
    }
    out
}

pub(crate) struct FlatTableResult {
    pub activated: Option<usize>,
    pub sort_changed: bool,
    pub changed: bool,
}

struct TreeFlatEntry {
    path: std::rc::Rc<[usize]>,
    id: std::rc::Rc<str>,
    depth: usize,
    expanded: bool,
}

fn tree_node_at_path<'a>(roots: &'a [TreeNode], path: &[usize]) -> Option<&'a TreeNode> {
    let (first, rest) = path.split_first()?;
    let mut node = roots.get(*first)?;
    let mut children = node.children.as_deref();
    for &index in rest {
        node = children?.get(index)?;
        children = node.children.as_deref();
    }
    Some(node)
}

#[derive(Default)]
struct TableTreeCache {
    valid: bool,
    version: u64,
    query: String,
    filter_type: usize,
    regex: bool,
    sort: Option<(usize, bool)>,
    collapsed_hash: u64,
    collapsed_len: usize,
    hide_system: Option<(usize, Option<usize>)>,
    hide_global_hooks: Option<usize>,
    tree_kind: u8,
    entries: std::rc::Rc<Vec<TreeFlatEntry>>,
}

impl TableTreeCache {
    #[allow(clippy::too_many_arguments)]
    fn matches(
        &self,
        version: u64,
        query: &str,
        filter_type: usize,
        regex: bool,
        sort: Option<(usize, bool)>,
        collapsed_hash: u64,
        collapsed_len: usize,
        hide_system: Option<(usize, Option<usize>)>,
        hide_global_hooks: Option<usize>,
        tree_kind: u8,
    ) -> bool {
        self.valid
            && self.version == version
            && self.query == query
            && self.filter_type == filter_type
            && self.regex == regex
            && self.sort == sort
            && self.collapsed_hash == collapsed_hash
            && self.collapsed_len == collapsed_len
            && self.hide_system == hide_system
            && self.hide_global_hooks == hide_global_hooks
            && self.tree_kind == tree_kind
    }
}

fn memory_layout_node_visible(node: &TreeNode, pool: [bool; 3]) -> bool {
    let Some(id) = node.id.as_deref() else {
        return true;
    };
    if id == "memlayout-big-pool" {
        return pool[2];
    }
    if let Some(rest) = id.strip_prefix("memlayout-big-pool-entry-") {
        if !pool[2] {
            return false;
        }
        let include_paged = pool[0] || !pool[1];
        let include_nonpaged = pool[1] || !pool[0];
        if rest.starts_with("nonpaged") {
            return include_nonpaged;
        }
        if rest.starts_with("paged") {
            return include_paged;
        }
        return true;
    }
    match id {
        "memlayout-nonpaged-pool" => pool[1],
        "memlayout-paged-pool" => pool[0],
        _ => true,
    }
}

struct FlatRowRef<'a> {
    id: String,
    cells: &'a [String],
    depth: usize,
    icon: Option<&'a str>,
    has_children: bool,
    expanded: bool,
    check_col: Option<usize>,
    check: Option<bool>,
    row_class: Option<&'a str>,
    cell_classes: Option<&'a [Option<String>]>,
    resource: Option<&'a crate::domain::scanner::ResourceNodeMeta>,
}

#[derive(Clone, Copy)]
enum RowClasses<'a> {
    None,
    Map(&'a Value),
    Slice(&'a [Option<String>]),
}

impl<'a> RowClasses<'a> {
    fn get(self, index: usize) -> Option<&'a str> {
        match self {
            Self::None => None,
            Self::Map(map) => map.get(&index.to_string()).and_then(Value::as_str),
            Self::Slice(classes) => classes.get(index).and_then(|class| class.as_deref()),
        }
    }
}

fn row_icon_at<'a>(row_icons: Option<&'a Value>, index: usize) -> Option<&'a str> {
    match row_icons? {
        Value::Object(map) => map.get(&index.to_string()).and_then(Value::as_str),
        Value::Array(items) => items.get(index).and_then(Value::as_str),
        _ => None,
    }
}

struct TableView<'a> {
    menu: Option<&'a str>,
    cols: &'a [Col],
    rows: &'a [Vec<String>],
    row_keys: &'a [String],
    tree_nodes: Option<&'a [TreeNode]>,
    tree_indent: f32,
    grid_table: bool,
    version: u64,
    mono_cols: &'a [usize],
    icon_col: Option<usize>,
    check_col: Option<usize>,
    row_icons: Option<&'a Value>,
    row_classes: RowClasses<'a>,
    cell_classes: Option<&'a [Vec<Option<String>>]>,
    striped: bool,
}

impl<'a> TableView<'a> {
    fn from_def(def: &'a TableDef) -> Self {
        Self {
            menu: def.menu.as_deref(),
            cols: &def.cols,
            rows: &def.rows,
            row_keys: &def.row_keys,
            tree_nodes: def.tree_nodes.as_deref(),
            tree_indent: def.tree_indent,
            grid_table: def.grid_table,
            version: def.version,
            mono_cols: &def.mono_cols,
            icon_col: def.icon_col,
            check_col: def.check_col,
            row_icons: Some(&def.row_icons),
            row_classes: match def.row_class.as_ref() {
                Some(value @ Value::Object(_)) => RowClasses::Map(value),
                _ => RowClasses::None,
            },
            cell_classes: None,
            striped: def.striped,
        }
    }
}

enum FlatRows<'a> {
    Direct {
        rows: &'a [Vec<String>],
        row_keys: &'a [String],
        check_col: Option<usize>,
        row_icons: Option<&'a Value>,
        row_classes: RowClasses<'a>,
        cell_classes: Option<&'a [Vec<Option<String>>]>,
    },
    Indexed {
        rows: &'a [Vec<String>],
        row_keys: &'a [String],
        indices: Rc<Vec<usize>>,
        check_col: Option<usize>,
        row_icons: Option<&'a Value>,
        row_classes: RowClasses<'a>,
        cell_classes: Option<&'a [Vec<Option<String>>]>,
    },
    Tree {
        rows: std::rc::Rc<Vec<TreeFlatEntry>>,
        roots: &'a [TreeNode],
    },
}

/// 没有显式 row_keys 的列表，用整行内容作为稳定身份，避免刷新后按索引漂移到别的条目。
fn selection_content_key(cells: &[String]) -> String {
    let mut key = String::new();
    for cell in cells {
        key.push_str(&cell.len().to_string());
        key.push(':');
        key.push_str(cell);
        key.push('|');
    }
    key
}

fn flat_table_position(rows: &[Vec<String>], order: Option<&[usize]>, key: &str) -> Option<usize> {
    match order {
        Some(order) => order.iter().position(|source| {
            rows.get(*source)
                .is_some_and(|cells| selection_content_key(cells) == key)
        }),
        None => rows
            .iter()
            .position(|cells| selection_content_key(cells) == key),
    }
}

fn selection_row_matches(row_keys: &[String], source: usize, cells: &[String], key: &str) -> bool {
    if let Some(id) = row_keys.get(source) {
        id.eq_ignore_ascii_case(key)
    } else {
        selection_content_key(cells) == key
    }
}

impl<'a> FlatRows<'a> {
    fn len(&self) -> usize {
        match self {
            Self::Direct { rows, .. } => rows.len(),
            Self::Indexed { indices, .. } => indices.len(),
            Self::Tree { rows, .. } => rows.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get<'s>(&'s self, index: usize) -> Option<FlatRowRef<'s>> {
        match self {
            Self::Direct {
                rows,
                row_keys,
                check_col,
                row_icons,
                row_classes,
                cell_classes,
            } => {
                let row = rows.get(index)?;
                Some(FlatRowRef {
                    id: row_keys
                        .get(index)
                        .cloned()
                        .unwrap_or_else(|| index.to_string()),
                    cells: row.as_slice(),
                    depth: 0,
                    icon: row_icon_at(*row_icons, index),
                    has_children: false,
                    expanded: false,
                    check_col: *check_col,
                    row_class: row_classes.get(index),
                    cell_classes: cell_classes
                        .and_then(|classes| classes.get(index))
                        .map(Vec::as_slice),
                    check: None,
                    resource: None,
                })
            }
            Self::Indexed {
                rows,
                row_keys,
                indices,
                check_col,
                row_icons,
                row_classes,
                cell_classes,
            } => {
                let source = *indices.get(index)?;
                let row = rows.get(source)?;
                Some(FlatRowRef {
                    id: row_keys
                        .get(source)
                        .cloned()
                        .unwrap_or_else(|| source.to_string()),
                    cells: row.as_slice(),
                    depth: 0,
                    icon: row_icon_at(*row_icons, source),
                    has_children: false,
                    expanded: false,
                    check_col: *check_col,
                    row_class: row_classes.get(source),
                    cell_classes: cell_classes
                        .and_then(|classes| classes.get(source))
                        .map(Vec::as_slice),
                    check: None,
                    resource: None,
                })
            }
            Self::Tree { rows, roots } => {
                let row = rows.get(index)?;
                let node = tree_node_at_path(roots, &row.path)?;
                Some(FlatRowRef {
                    id: row.id.to_string(),
                    cells: node.cells.as_slice(),
                    depth: row.depth,
                    icon: node.icon.as_deref(),
                    has_children: node.children.is_some(),
                    expanded: row.expanded,
                    check_col: None,
                    check: node.check,
                    row_class: node.row_class.as_deref(),
                    cell_classes: None,
                    resource: node.resource.as_ref(),
                })
            }
        }
    }

    /// 当前显示行的稳定选择身份：优先 row_keys，缺失时退回整行内容。
    fn selection_id(&self, display_index: usize) -> Option<String> {
        match self {
            Self::Direct { rows, row_keys, .. } => {
                let cells = rows.get(display_index)?;
                Some(
                    row_keys
                        .get(display_index)
                        .cloned()
                        .unwrap_or_else(|| selection_content_key(cells)),
                )
            }
            Self::Indexed {
                rows,
                row_keys,
                indices,
                ..
            } => {
                let source = *indices.get(display_index)?;
                let cells = rows.get(source)?;
                Some(
                    row_keys
                        .get(source)
                        .cloned()
                        .unwrap_or_else(|| selection_content_key(cells)),
                )
            }
            Self::Tree { rows, .. } => rows.get(display_index).map(|row| row.id.to_string()),
        }
    }

    /// 在排序/过滤后的展示顺序里把指定行钉回原位置，避免动态数据刷新时选中行跳动。
    fn pin_row_to_position(&mut self, key: &str, target: usize) {
        match self {
            Self::Direct {
                rows,
                row_keys,
                check_col,
                row_icons,
                row_classes,
                cell_classes,
            } => {
                let Some(from) = rows.iter().enumerate().position(|(source, cells)| {
                    selection_row_matches(row_keys, source, cells, key)
                }) else {
                    return;
                };
                if from == target || target >= rows.len() {
                    return;
                }
                let mut indices: Vec<usize> = (0..rows.len()).collect();
                let row = indices.remove(from);
                indices.insert(target, row);
                *self = Self::Indexed {
                    rows,
                    row_keys,
                    indices: Rc::new(indices),
                    check_col: *check_col,
                    row_icons: *row_icons,
                    row_classes: *row_classes,
                    cell_classes: *cell_classes,
                };
            }
            Self::Indexed {
                rows,
                row_keys,
                indices,
                ..
            } => {
                let Some(from) = indices.iter().position(|source| {
                    rows.get(*source)
                        .is_some_and(|cells| selection_row_matches(row_keys, *source, cells, key))
                }) else {
                    return;
                };
                if from == target || target >= indices.len() {
                    return;
                }
                let mut reordered = (**indices).clone();
                let row = reordered.remove(from);
                reordered.insert(target, row);
                *indices = Rc::new(reordered);
            }
            Self::Tree { .. } => {}
        }
    }

    /// 按稳定选择身份定位当前显示行；hint 为上一帧的显示位置，命中时避免全表扫描。
    fn position_by_selection_id(&self, key: &str, hint: Option<usize>) -> Option<usize> {
        if let Some(index) = hint
            && self.selection_id(index).is_some_and(|id| id == key)
        {
            return Some(index);
        }
        match self {
            Self::Direct { rows, row_keys, .. } => rows
                .iter()
                .enumerate()
                .position(|(source, cells)| selection_row_matches(row_keys, source, cells, key)),
            Self::Indexed {
                rows,
                row_keys,
                indices,
                ..
            } => indices.iter().position(|source| {
                rows.get(*source)
                    .is_some_and(|cells| selection_row_matches(row_keys, *source, cells, key))
            }),
            Self::Tree { rows, .. } => rows
                .iter()
                .position(|row| row.id.as_ref().eq_ignore_ascii_case(key)),
        }
    }
}

#[derive(Default)]
struct TableFilterCache {
    valid: bool,
    version: u64,
    query: String,
    filter_type: usize,
    regex: bool,
    sort: Option<(usize, bool)>,
    hide_system: Option<(usize, Option<usize>)>,
    hide_global_hooks: Option<usize>,
    extra_filter: u64,
    row_count: usize,
    indices: Rc<Vec<usize>>,
}

impl TableFilterCache {
    #[allow(clippy::too_many_arguments)]
    fn matches(
        &self,
        version: u64,
        query: &str,
        filter_type: usize,
        regex: bool,
        sort: Option<(usize, bool)>,
        hide_system: Option<(usize, Option<usize>)>,
        hide_global_hooks: Option<usize>,
        extra_filter: u64,
        row_count: usize,
    ) -> bool {
        self.valid
            && self.version == version
            && self.query == query
            && self.filter_type == filter_type
            && self.regex == regex
            && self.sort == sort
            && self.hide_system == hide_system
            && self.hide_global_hooks == hide_global_hooks
            && self.extra_filter == extra_filter
            && self.row_count == row_count
    }
}

#[derive(Clone, Default)]
struct PortRowFilter {
    show_v4: bool,
    show_v6: bool,
    tcp_listen: bool,
    tcp_conn: bool,
    udp: bool,
}

impl PortRowFilter {
    fn is_default(&self) -> bool {
        self.show_v4 && self.show_v6 && self.tcp_listen && self.tcp_conn && self.udp
    }

    fn signature(&self) -> u64 {
        let mut bits = 0u64;
        bits |= self.show_v4 as u64;
        bits |= (self.show_v6 as u64) << 1;
        bits |= (self.tcp_listen as u64) << 2;
        bits |= (self.tcp_conn as u64) << 3;
        bits |= (self.udp as u64) << 4;
        bits
    }

    fn matches(&self, row: &[String]) -> bool {
        let protocol = row.first().map(String::as_str).unwrap_or("");
        let state = row.get(3).map(String::as_str).unwrap_or("");
        let local = row.get(1).map(String::as_str).unwrap_or("");
        let local_ip = local_endpoint_ip(local);
        let is_v6 = local.starts_with('[') || local_ip.contains(':');
        match protocol {
            "TCP" => {
                if state == "LISTEN" {
                    if !self.tcp_listen {
                        return false;
                    }
                } else if !self.tcp_conn {
                    return false;
                }
            }
            "UDP" => {
                if !self.udp {
                    return false;
                }
            }
            _ => {}
        }
        if is_v6 { self.show_v6 } else { self.show_v4 }
    }
}

fn local_endpoint_ip(endpoint: &str) -> &str {
    let endpoint = endpoint.trim();
    if let Some(rest) = endpoint.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    endpoint
        .rsplit_once(':')
        .map(|(ip, _)| ip)
        .unwrap_or(endpoint)
}

#[allow(clippy::too_many_arguments)]
fn collect_tree_entries(
    nodes: &[TreeNode],
    collapsed: &HashSet<String>,
    matcher: &WildcardMatcher,
    filter_type: usize,
    depth: usize,
    path_str: &str,
    path: &mut Vec<usize>,
    out: &mut Vec<TreeFlatEntry>,
    force_expand: bool,
    node_filter: Option<&dyn Fn(&TreeNode) -> bool>,
    sort: Option<Sort>,
) -> bool {
    let mut any = false;
    let ordered: Option<Vec<usize>> = sort.map(|sort| {
        let dir = sort_dir(sort);
        let mut ordered: Vec<usize> = (0..nodes.len()).collect();
        ordered.sort_by(|a, b| {
            let sa = nodes[*a]
                .cells
                .get(sort.column)
                .map(String::as_str)
                .unwrap_or("");
            let sb = nodes[*b]
                .cells
                .get(sort.column)
                .map(String::as_str)
                .unwrap_or("");
            sort_compare(sa, sb, dir)
        });
        ordered
    });
    let count = ordered.as_ref().map_or(nodes.len(), Vec::len);
    for display_index in 0..count {
        let node_index = ordered
            .as_ref()
            .map_or(display_index, |ordered| ordered[display_index]);
        let node = &nodes[node_index];
        if node_filter.is_some_and(|visible| !visible(node)) {
            continue;
        }
        let id = match node.id.as_deref() {
            Some(id) => Cow::Borrowed(id),
            None => Cow::Owned(format!("{path_str}.{display_index}")),
        };
        let children = node.children.as_deref().unwrap_or(&[]);
        let has_children = node.children.is_some();
        let collapsed_now = matcher.is_empty() && !force_expand && collapsed.contains(id.as_ref());
        let mut child_entries = Vec::new();
        let child_match = if has_children && !collapsed_now {
            path.push(node_index);
            let matched = collect_tree_entries(
                children,
                collapsed,
                matcher,
                filter_type,
                depth + 1,
                id.as_ref(),
                path,
                &mut child_entries,
                force_expand,
                node_filter,
                sort,
            );
            path.pop();
            matched
        } else {
            false
        };
        let self_match = matcher.is_empty() || matcher.matches_cells(&node.cells, filter_type);
        let keep = matcher.is_empty() || self_match || child_match;
        if !keep {
            continue;
        }
        any = true;
        let expanded = if matcher.is_empty() && !force_expand {
            !collapsed.contains(id.as_ref())
        } else {
            true
        };
        path.push(node_index);
        out.push(TreeFlatEntry {
            path: std::rc::Rc::from(path.as_slice()),
            id: std::rc::Rc::from(id.as_ref()),
            depth,
            expanded,
        });
        path.pop();
        if has_children && expanded {
            out.extend(child_entries);
        }
    }
    any
}

fn operation_error_toast(error: impl Into<crate::application::error::AppError>) -> ToastMessage {
    crate::application::presenter::toast_message(&error.into())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TableRedirectInput {
    Text,
    Backspace,
}
