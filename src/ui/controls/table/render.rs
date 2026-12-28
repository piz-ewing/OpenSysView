use super::*;

use crate::domain::signature;

fn tree_collapsed_signature(set: &std::collections::HashSet<String>) -> (u64, usize) {
    use std::hash::{Hash, Hasher};
    let mut sum = 0u64;
    let mut xor = 0u64;
    for value in set {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        value.hash(&mut hasher);
        let hash = hasher.finish();
        sum = sum.wrapping_add(hash);
        xor ^= hash;
    }
    (sum ^ xor.rotate_left(17), set.len())
}

impl App {
    /// 简单数据表的公共渲染入口：共享列宽、滚动条槽位、滚动位置保持、
    /// 虚拟化行迭代和过滤排序缓存，调用方只提供借用/共享的数据快照。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn render_flat_table(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        cols: &[Col],
        rows: &[Vec<String>],
        order: Option<&[usize]>,
        fill_last_column: bool,
        row_height: f32,
        selected: &mut Option<usize>,
        mut sort: Option<&mut Option<Sort>>,
    ) -> FlatTableResult {
        let width_key = table_layout_key(host);
        let column_state = TableColumnState::take(self, &width_key, cols.len());
        let visible_sources = column_state.visible.clone();
        let headers: Vec<String> = column_state
            .visible
            .iter()
            .map(|&source| tr(&cols[source].t).into_owned())
            .collect();
        let columns: Vec<TableColumn> = column_state
            .visible
            .iter()
            .zip(headers.iter())
            .enumerate()
            .map(|(display, (&source, header))| {
                let col = &cols[source];
                if fill_last_column && display + 1 == column_state.len() {
                    TableColumn::new(header).w_fill().sortable().resizable()
                } else {
                    TableColumn::new(header)
                        .w(col.w.max(30.0))
                        .sortable()
                        .resizable()
                }
            })
            .collect();
        let row_count = order.map_or(rows.len(), |order| order.len());
        let pending_filter_return = self.pending_filter_selection_return(host);
        if let Some(action) = pending_filter_return {
            match action {
                FilterSelectionReturn::Clear => {
                    self.filter_selection_before.remove(host);
                    *selected = None;
                }
                FilterSelectionReturn::Restore => {
                    let key = self.take_pre_filter_selection(host);
                    *selected = key.and_then(|key| flat_table_position(rows, order, &key));
                }
            }
        } else if selected.is_some() {
            if let Some(key) = self.table_selected_key.get(host) {
                *selected = flat_table_position(rows, order, key);
            }
        } else {
            self.table_selected_key.remove(host);
            self.selected_row_keys.remove(host);
        }
        let mut widths = column_state.initial_widths();
        let gutter = self.table_gutter_enabled(&width_key);
        let canonical_sort = sort.as_deref().copied().flatten();
        let mut table_sort = column_state.sort_to_display(canonical_sort);
        let hidden_sort = canonical_sort.is_some() && table_sort.is_none();
        let (row_selected_bg, row_selected_fg) =
            crate::ui::theme::table_selection_colors(ui.theme());
        let mut builder = ui
            .table(&columns, row_count)
            .h_fill()
            .row_height(row_height)
            .column_widths(&mut widths)
            .selected(selected)
            .selected_bg(row_selected_bg)
            .selected_text_color(row_selected_fg);
        if sort.is_some() {
            builder = builder.sort(&mut table_sort);
        }
        if gutter {
            builder = builder.scrollbar_gutter();
        }
        let table = builder.show(|row, index| {
            let source = match order {
                Some(order) => match order.get(index) {
                    Some(source) => *source,
                    None => return,
                },
                None => index,
            };
            let Some(cells) = rows.get(source) else {
                return;
            };
            for display in 0..column_state.len() {
                let source_col = column_state.source(display);
                let text = cells.get(source_col).map(String::as_str).unwrap_or("");
                row.text(tr(text)).truncate();
            }
        });
        if let Some(sort) = sort.as_deref_mut()
            && (hidden_sort || table.sort_changed())
        {
            *sort = column_state.sort_from_display(table_sort);
        }
        if table.response().focused() && table.response().changed() {
            // 过滤生效后用户又手动选择了表项：丢弃过滤前的选中记录。
            self.filter_selection_before.remove(host);
        }
        let selected_source = selected.and_then(|index| match order {
            Some(order) => order.get(index).copied(),
            None => Some(index),
        });
        if table.sort_changed() {
            *selected = None;
            self.table_selected_key.remove(host);
            self.note_selected_row_key(host, None);
            self.filter_selection_before.remove(host);
        } else {
            let selected_key = selected_source
                .and_then(|source| rows.get(source))
                .map(|cells| selection_content_key(cells));
            if let Some(key) = selected_key.clone() {
                self.table_selected_key.insert(host.to_owned(), key.clone());
                self.note_selected_row_key(host, Some(key));
            } else {
                self.table_selected_key.remove(host);
                self.note_selected_row_key(host, None);
            }
        }
        self.register_table_response(ui, host, &table.response());
        self.sync_scroll_position(ui, &format!("table:{host}"), &table.response());
        self.update_table_gutter(ui, &width_key, &table.response());
        let row_h = table_row_height(ui, row_height);
        let header_hit = header_secondary_clicked(ui, &table, row_h);
        let effective_widths: Vec<f32> = visible_sources
            .iter()
            .enumerate()
            .map(|(display, &source)| {
                widths
                    .get(display)
                    .copied()
                    .filter(|width| *width >= 0.0)
                    .unwrap_or_else(|| cols[source].w.max(30.0))
            })
            .collect();
        let columns_changed = column_state.finish(self, &widths);
        if columns_changed {
            self.save_config();
        }
        self.handle_header_context_menu(
            ui,
            &width_key,
            cols,
            &table,
            &visible_sources,
            &effective_widths,
            fill_last_column,
            true,
            header_hit,
        );
        FlatTableResult {
            activated: table.activated(),
            sort_changed: table.sort_changed() || hidden_sort,
            changed: table.changed(),
        }
    }

    pub fn table_pane(&mut self, ui: &mut Ui<'_>, host: &str, key: &str, show_filter: bool) {
        let Some(def) = self.data.tables.get(key).cloned() else {
            ui.text(format!("{}: {key}", t!("missing_table"))).muted();
            return;
        };
        self.table_pane_def(ui, host, &def, show_filter);
    }

    /// 渲染由 Windows API 采集的动态详情表（进程属性等）。
    pub fn detail_table(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        table: &DetailTable,
        menu: Option<String>,
        show_filter: bool,
    ) {
        self.detail_table_inner(ui, host, table, menu, show_filter, false);
    }

    /// 以灰白网格样式渲染详情表（日志详情等只读表格）。
    pub fn detail_table_grid(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        table: &DetailTable,
        menu: Option<String>,
        show_filter: bool,
    ) {
        self.detail_table_inner(ui, host, table, menu, show_filter, true);
    }

    pub(crate) fn detail_table_inner(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        table: &DetailTable,
        menu: Option<String>,
        show_filter: bool,
        grid_table: bool,
    ) {
        let cols: Vec<Col> = table
            .columns
            .iter()
            .map(|(title, width)| Col {
                t: title.clone(),
                w: *width,
            })
            .collect();
        let has_tree =
            table.depths.len() == table.rows.len() && table.depths.iter().any(|depth| *depth > 0);
        let tree_nodes = if has_tree {
            let mut index = 0usize;
            Some(build_detail_nodes(
                &table.rows,
                &table.depths,
                &table.row_classes,
                &mut index,
                0,
            ))
        } else {
            None
        };
        let view = TableView {
            menu: menu.as_deref(),
            cols: &cols,
            rows: &table.rows,
            row_keys: &table.row_keys,
            tree_nodes: tree_nodes.as_deref(),
            tree_indent: 0.0,
            grid_table,
            version: 0,
            mono_cols: &table.mono_cols,
            icon_col: table.icon_col,
            check_col: None,
            row_icons: Some(&table.row_icons),
            row_classes: RowClasses::Slice(&table.row_classes),
            cell_classes: Some(&table.cell_classes),
            striped: table.striped,
        };
        self.table_pane_view(ui, host, &view, show_filter);
    }

    pub fn table_pane_def<'d>(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        def: &'d TableDef,
        show_filter: bool,
    ) {
        let view = TableView::from_def(def);
        self.table_pane_view(ui, host, &view, show_filter);
    }

    /// 复用表定义渲染外部持有的动态行，避免每帧克隆整个 TableDef。
    pub(crate) fn table_pane_dynamic<'d>(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        def: &'d TableDef,
        rows: &'d [Vec<String>],
        version: u64,
        show_filter: bool,
    ) {
        self.table_pane_dynamic_with_classes(ui, host, def, rows, version, None, show_filter);
    }

    pub(crate) fn table_pane_dynamic_with_classes<'d>(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        def: &'d TableDef,
        rows: &'d [Vec<String>],
        version: u64,
        row_classes: Option<&'d Value>,
        show_filter: bool,
    ) {
        let mut view = TableView::from_def(def);
        view.rows = rows;
        view.version = version;
        if let Some(classes) = row_classes {
            view.row_classes = match classes {
                Value::Object(_) => RowClasses::Map(classes),
                _ => RowClasses::None,
            };
        }
        self.table_pane_view(ui, host, &view, show_filter);
    }

    fn table_pane_view<'d>(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        view: &TableView<'d>,
        show_filter: bool,
    ) {
        let width_key = table_layout_key(host);
        let query = self.table_filter.get(host).cloned().unwrap_or_default();
        let filter_type = self.table_filter_type.get(host).copied().unwrap_or(0);
        let regex = self.table_regex.get(&width_key).copied().unwrap_or(true);
        let matcher = WildcardMatcher::new(&query, regex);
        let collapsed = self.table_collapsed.get(host).cloned().unwrap_or_default();
        let mut sort = self.table_sort.get(&width_key).copied().flatten();
        let mut selected = self.table_selected.get(host).copied().flatten();
        let column_state = TableColumnState::take(self, &width_key, view.cols.len());
        let visible_sources = column_state.visible.clone();
        let mut widths = column_state.initial_widths();
        let mut table_sort = column_state.sort_to_display(sort);
        let hidden_sort = sort.is_some() && table_sort.is_none();
        let mut sort_changed = hidden_sort;
        if hidden_sort {
            sort = None;
            self.table_sort.insert(width_key.clone(), None);
        }

        let hide_key = view.menu.unwrap_or("");
        let hide_system = match hide_key {
            "p_thread" | "thread_stack" => self.thread_hide_system_module,
            "p_module" => self.module_hide_system_module,
            other => self
                .table_hide_system_modules
                .get(other)
                .copied()
                .unwrap_or(false),
        };
        let module_hide = if hide_system {
            system_module_columns(view.cols)
        } else {
            None
        };
        let global_hook_hide = if self.gui_global_hooks_only {
            gui_global_hook_filter(hide_key, view.cols)
        } else {
            None
        };
        let port_filter = (self.data.table_key_for(host) == Some("ports")).then(|| PortRowFilter {
            show_v4: self.port_filter_v4,
            show_v6: self.port_filter_v6,
            tcp_listen: self.port_filter_tcp_listen,
            tcp_conn: self.port_filter_tcp_conn,
            udp: self.port_filter_udp,
        });
        let port_filter_active = port_filter
            .as_ref()
            .is_some_and(|filter| !filter.is_default());
        let port_filter_signature = if port_filter_active {
            port_filter
                .as_ref()
                .map(PortRowFilter::signature)
                .unwrap_or(0)
        } else {
            0
        };

        let mut rows: FlatRows<'d> = if let Some(tree_nodes) = view.tree_nodes {
            let memory_pool = self.k_mem_pool;
            let node_filter: Option<Box<dyn Fn(&TreeNode) -> bool>> = (host == "table-memLayout")
                .then(|| {
                    Box::new(move |node: &TreeNode| memory_layout_node_visible(node, memory_pool))
                        as Box<dyn Fn(&TreeNode) -> bool>
                });
            let sort_key = sort.map(|sort| {
                (
                    sort.column,
                    matches!(sort.direction, SortDirection::Descending),
                )
            });
            let (collapsed_hash, collapsed_len) = tree_collapsed_signature(&collapsed);
            let tree_kind = if host == "table-memLayout" {
                0x80 | (memory_pool[0] as u8)
                    | ((memory_pool[1] as u8) << 1)
                    | ((memory_pool[2] as u8) << 2)
            } else {
                0
            };
            let entries = ui.local_mut(
                ("table_tree_cache", host.to_owned()),
                TableTreeCache::default,
                |cache| {
                    if !cache.matches(
                        view.version,
                        &query,
                        filter_type,
                        regex,
                        sort_key,
                        collapsed_hash,
                        collapsed_len,
                        module_hide,
                        global_hook_hide,
                        tree_kind,
                    ) {
                        let mut flat = Vec::new();
                        let mut path = Vec::new();
                        collect_tree_entries(
                            tree_nodes,
                            &collapsed,
                            &matcher,
                            filter_type,
                            0,
                            "",
                            &mut path,
                            &mut flat,
                            false,
                            node_filter.as_deref(),
                            sort,
                        );
                        if module_hide.is_some() || global_hook_hide.is_some() {
                            flat.retain(|entry| {
                                let Some(node) = tree_node_at_path(tree_nodes, &entry.path) else {
                                    return false;
                                };
                                let module_hidden =
                                    module_hide.is_some_and(|(path_col, company_col)| {
                                        is_system_module_cells(&node.cells, path_col, company_col)
                                    });
                                let hook_hidden = global_hook_hide.is_some_and(|thread_col| {
                                    is_global_gui_hook_cells(&node.cells, thread_col)
                                });
                                !module_hidden && !hook_hidden
                            });
                        }
                        cache.entries = std::rc::Rc::new(flat);
                        cache.valid = true;
                        cache.version = view.version;
                        cache.query = query.clone();
                        cache.filter_type = filter_type;
                        cache.regex = regex;
                        cache.sort = sort_key;
                        cache.collapsed_hash = collapsed_hash;
                        cache.collapsed_len = collapsed_len;
                        cache.hide_system = module_hide;
                        cache.hide_global_hooks = global_hook_hide;
                        cache.tree_kind = tree_kind;
                    }
                    std::rc::Rc::clone(&cache.entries)
                },
            );
            FlatRows::Tree {
                rows: entries,
                roots: tree_nodes,
            }
        } else {
            let sort_key =
                sort.map(|s| (s.column, matches!(s.direction, SortDirection::Descending)));
            let needs_filter_or_sort = !matcher.is_empty()
                || sort.is_some()
                || module_hide.is_some()
                || global_hook_hide.is_some()
                || port_filter_active;
            if needs_filter_or_sort {
                let indices = ui.local_mut(
                    ("table_filter_cache", host.to_owned()),
                    TableFilterCache::default,
                    |cache| {
                        if cache.matches(
                            view.version,
                            &query,
                            filter_type,
                            regex,
                            sort_key,
                            module_hide,
                            global_hook_hide,
                            port_filter_signature,
                            view.rows.len(),
                        ) {
                            Rc::clone(&cache.indices)
                        } else {
                            let mut indices: Vec<usize> = view
                                .rows
                                .iter()
                                .enumerate()
                                .filter(|(_, row)| matcher.matches_cells(row, filter_type))
                                .filter(|(_, row)| {
                                    module_hide.is_none_or(|(path_col, company_col)| {
                                        !is_system_module_cells(row, path_col, company_col)
                                    })
                                })
                                .filter(|(_, row)| {
                                    global_hook_hide.is_none_or(|thread_col| {
                                        is_global_gui_hook_cells(row, thread_col)
                                    })
                                })
                                .filter(|(_, row)| {
                                    !port_filter_active
                                        || port_filter
                                            .as_ref()
                                            .is_some_and(|filter| filter.matches(row))
                                })
                                .map(|(index, _)| index)
                                .collect();
                            if let Some(s) = sort {
                                let dir = sort_dir(s);
                                indices.sort_by(|a, b| {
                                    let sa = view.rows[*a]
                                        .get(s.column)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    let sb = view.rows[*b]
                                        .get(s.column)
                                        .map(String::as_str)
                                        .unwrap_or("");
                                    sort_compare(sa, sb, dir)
                                });
                            }
                            cache.valid = true;
                            cache.version = view.version;
                            cache.query = query.clone();
                            cache.filter_type = filter_type;
                            cache.regex = regex;
                            cache.sort = sort_key;
                            cache.hide_system = module_hide;
                            cache.hide_global_hooks = global_hook_hide;
                            cache.extra_filter = port_filter_signature;
                            cache.row_count = view.rows.len();
                            let indices = Rc::new(indices);
                            cache.indices = Rc::clone(&indices);
                            indices
                        }
                    },
                );
                FlatRows::Indexed {
                    rows: view.rows,
                    row_keys: view.row_keys,
                    indices,
                    check_col: view.check_col,
                    row_icons: view.row_icons,
                    row_classes: view.row_classes,
                    cell_classes: view.cell_classes,
                }
            } else {
                FlatRows::Direct {
                    rows: view.rows,
                    row_keys: view.row_keys,
                    check_col: view.check_col,
                    row_icons: view.row_icons,
                    row_classes: view.row_classes,
                    cell_classes: view.cell_classes,
                }
            }
        };

        let pending_filter_return = self.pending_filter_selection_return(host);
        if pending_filter_return.is_none()
            && let Some(key) = self.table_selected_key.get(host)
        {
            // 按稳定行键找回选中行，并尽量把它保持在原来的显示位置；
            // 动态排序/刷新时其他行重排，但选中行不上下跳动。
            let previous_index = selected;
            let recycled_scroll = self.pending_table_select.contains_key(host);
            match rows.position_by_selection_id(key, previous_index) {
                Some(new_index) => {
                    if !recycled_scroll
                        && let Some(old_index) = previous_index
                        && old_index < rows.len()
                        && old_index != new_index
                    {
                        rows.pin_row_to_position(key, old_index);
                        selected = rows
                            .position_by_selection_id(key, Some(old_index))
                            .or(Some(new_index));
                    } else {
                        selected = Some(new_index);
                    }
                }
                None => selected = None,
            }
        }
        if let Some(action) = pending_filter_return {
            match action {
                FilterSelectionReturn::Clear => {
                    self.filter_selection_before.remove(host);
                    selected = None;
                }
                FilterSelectionReturn::Restore => {
                    let key = self.take_pre_filter_selection(host);
                    selected = key.and_then(|key| rows.position_by_selection_id(&key, None));
                }
            }
        }
        // Keep a pending selection until its row actually exists: dynamic trees and async
        // directory listings can show the target a frame or more later.
        let pending_select_key = self.pending_table_select.get(host).cloned();
        let pending_scroll_row = pending_select_key
            .as_deref()
            .and_then(|key| rows.position_by_selection_id(key, None));
        if pending_scroll_row.is_some() {
            self.pending_table_select.remove(host);
            if let Some(key) = pending_select_key {
                self.pending_table_scroll.insert(host.to_owned(), key);
            }
        }
        let scroll_target_row = if pending_scroll_row.is_some() {
            pending_scroll_row
        } else if let Some(key) = self.pending_table_scroll.get(host).cloned() {
            match rows.position_by_selection_id(&key, None) {
                Some(row) => Some(row),
                None => {
                    self.pending_table_scroll.remove(host);
                    None
                }
            }
        } else {
            None
        };

        let headers: Vec<String> = visible_sources
            .iter()
            .map(|&source| tr(&view.cols[source].t).into_owned())
            .collect();
        let mut header_hit = false;
        let mut header_table_response = None;
        // ʼ�ձ���ͬһ���ڵ���ر���/��̬��֧��������˽���ڿ���ǿ�֮���л�ʱ
        // �ı�����������ؼ�����λ���뽹�� ID��
        ui.column().w_fill().h_fill().gap(0).children(|ui| {
            if rows.is_empty() {
                let columns: Vec<TableColumn> = visible_sources
                    .iter()
                    .zip(headers.iter())
                    .map(|(&source, header)| {
                        let col = &view.cols[source];
                        TableColumn::new(header)
                            .w(col.w.max(30.0))
                            .sortable()
                            .resizable()
                    })
                    .collect();
                let gutter = self.table_gutter_enabled(&width_key);
                let mut builder = ui
                    .table(&columns, 0)
                    .h_fill()
                    .row_height(23)
                    .column_widths(&mut widths);
                if gutter {
                    builder = builder.scrollbar_gutter();
                }
                let table = builder.show(|_, _| {});
                self.register_table_response(ui, host, &table.response());
                self.update_table_gutter(ui, &width_key, &table.response());
                let row_h = table_row_height(ui, 23.0);
                let header_clicked = header_secondary_clicked(ui, &table, row_h);
                header_hit = header_clicked;
                header_table_response = Some(table);
                if let Some(menu_key) = view.menu.filter(|key| !key.is_empty()) {
                    let response = table.response();
                    if !header_clicked {
                        self.render_empty_table_menu(ui, host, menu_key, &response);
                    }
                }
            } else {
                let dark = ui.theme().is_dark();
                let palette =
                    crate::ui::theme::system_palette::resolve_system_palette(&self.settings, dark);
                let struct_color = palette[3];
                let non_ms_color = palette[4];
                let exited_color = palette[0];
                let new_color = palette[1];
                let running_color = palette[2];
                let disabled_color = palette[6];
                let muted_color = palette[5];
                let alt_color = palette[7];
                // 行样式类可空格分隔组合，例如 "row-yellow row-green-name"；
                // 行背景取其中第一个具备背景色的类，名称列绿色由 row-green-name 单独决定。
                let row_color_for = |class: Option<&str>| {
                    class.and_then(|class| {
                        class.split_whitespace().find_map(|token| match token {
                            "row-struct" | "row-group" => Some(struct_color),
                            "row-yellow" | "row-private-exec" => Some(non_ms_color),
                            "row-non-module" if self.thread_highlight_non_module => {
                                Some(non_ms_color)
                            }
                            "row-new" => Some(new_color),
                            "row-green" => Some(running_color),
                            "row-gray" => Some(disabled_color),
                            "row-red" => Some(exited_color),
                            "row-muted" => Some(muted_color),
                            _ => None,
                        })
                    })
                };
                // 收集状态等语义状态使用“系统颜色修改”里的配置色，不硬编码具体色值。
                let status_color_for = |class: Option<&str>| {
                    class.and_then(|class| {
                        class.split_whitespace().find_map(|token| match token {
                            "row-status-ok" => Some(running_color),
                            "row-status-failed" => Some(exited_color),
                            "row-status-collecting" => Some(non_ms_color),
                            "row-status-stopped" => Some(disabled_color),
                            _ => None,
                        })
                    })
                };
                let table_colors = crate::ui::theme::table_colors();
                let hover_overlay = crate::ui::theme::table_hover_overlay(ui.theme());
                let (row_selected_bg, row_selected_fg) =
                    crate::ui::theme::table_selection_colors(ui.theme());
                let row_h = table_row_height(ui, 23.0);
                let anchor_scroll =
                    if pending_scroll_row.is_none() && pending_filter_return.is_none() {
                        self.table_view_anchors
                            .get(host)
                            .and_then(|(anchor_key, old_index)| {
                                rows.position_by_selection_id(anchor_key, Some(*old_index))
                                    .map(|new_index| (new_index as f32 - *old_index as f32) * row_h)
                            })
                            .unwrap_or(0.0)
                    } else {
                        0.0
                    };
                let selected_before = selected;
                let table_width = ui.available_width();
                let strip_width = table_content_width(
                    visible_sources
                        .iter()
                        .map(|&source| view.cols[source].w.max(30.0)),
                    &widths,
                )
                .max(table_width)
                    + TABLE_HORIZONTAL_PADDING * 2.0;
                let gutter = self.table_gutter_enabled(&width_key);
                let columns: Vec<TableColumn> = visible_sources
                    .iter()
                    .zip(headers.iter())
                    .map(|(&source, header)| {
                        let col = &view.cols[source];
                        TableColumn::new(header)
                            .w(col.w.max(30.0))
                            .sortable()
                            .resizable()
                    })
                    .collect();
                let mut toggles: Vec<String> = Vec::new();
                let mut check_toggles: Vec<(String, bool)> = Vec::new();
                let table_key = self.data.table_key_for(host).unwrap_or("").to_owned();
                let uses_grid = view.tree_nodes.is_none() && view.grid_table;
                // [OpenSysView cpui extension] row_mode 使用 cpui 原生行多选；grid 模式使用 cpui 原生单元格选择。
                let row_mode = !uses_grid;
                let mut row_selection = if row_mode {
                    let stored = self
                        .table_row_selection
                        .get(host)
                        .cloned()
                        .unwrap_or_default();
                    if let Some(keys) = self.table_row_selection_keys.get(host) {
                        let hints: Vec<usize> = stored.iter().copied().collect();
                        keys.iter()
                            .enumerate()
                            .filter_map(|(index, key)| {
                                rows.position_by_selection_id(key, hints.get(index).copied())
                            })
                            .collect()
                    } else {
                        stored
                    }
                } else {
                    BTreeSet::new()
                };
                row_selection.retain(|row| *row < rows.len());
                if let Some(index) = pending_scroll_row {
                    selected = Some(index);
                    row_selection.clear();
                    row_selection.insert(index);
                }
                let mut cell_selection = if !row_mode {
                    self.table_cell_selection
                        .get(host)
                        .cloned()
                        .unwrap_or_default()
                } else {
                    BTreeSet::new()
                };
                cell_selection
                    .retain(|(row, col)| *row < rows.len() && *col < visible_sources.len());
                if pending_filter_return.is_some() {
                    row_selection.clear();
                    cell_selection.clear();
                    if let Some(row) = selected {
                        if row_mode {
                            row_selection.insert(row);
                        } else {
                            cell_selection.insert((row, 0));
                        }
                    }
                }
                let rendered_row_sel = row_selection.clone();
                let rendered_cell_sel = cell_selection.clone();
                let rendered_widths = widths.clone();
                let mono_flags: Vec<bool> = visible_sources
                    .iter()
                    .map(|&source| view.mono_cols.contains(&source))
                    .collect();
                let pointer_pos = ui.input().pointer;
                let menu_open = ui.context_menu_open();
                let mut cpui_selected = if row_mode { selected } else { None };
                // [OpenSysView cpui extension] 记录鼠标所在行，供拖拽选择和焦点/空白点击判断使用。
                let pointer_row = Cell::new(None::<usize>);
                // 真正由表格行接收到的按下行；点击复选框/展开箭头时事件属于子控件，
                // 行的 pressed 为 false，因此不会同时改动行选中状态。
                let pressed_row = Cell::new(None::<usize>);
                // 点击复选框/展开箭头时不改动行/单元格选择。
                let child_pressed = Cell::new(false);
                let table_surface = ui.theme().surface;
                let foreground = ui.theme().foreground;
                let mut table_builder = ui
                    .table(&columns, rows.len())
                    .h_fill()
                    .row_height(23)
                    .column_widths(&mut widths)
                    .column_gap(TABLE_COLUMN_GAP)
                    .sort(&mut table_sort)
                    .selected(&mut cpui_selected)
                    .selected_bg(Color::hex(0).alpha(0.0))
                    .selected_text_color(row_selected_fg);
                if row_mode {
                    table_builder = table_builder.selection(&mut row_selection);
                } else {
                    table_builder = table_builder.cell_selection(&mut cell_selection);
                }
                if uses_grid && view.striped {
                    table_builder = table_builder.stripe(alt_color);
                }
                if let Some(colors) = table_colors {
                    table_builder = table_builder
                        .header_bg(colors.header_bg)
                        .header_text_color(colors.header_fg)
                        .header_divider(colors.header_divider);
                }
                if gutter {
                    table_builder = table_builder.scrollbar_gutter();
                }
                if anchor_scroll != 0.0 {
                    table_builder = table_builder.scroll_by(anchor_scroll);
                }
                let icons = &mut self.icons;
                let table = table_builder.show(|row, index| {
                    if let Some((px, py)) = pointer_pos {
                        let rect = row.response().rect();
                        if rect.w > 0.0
                            && rect.h > 0.0
                            && px >= rect.x
                            && px <= rect.x + rect.w
                            && py >= rect.y
                            && py <= rect.y + rect.h
                        {
                            pointer_row.set(Some(index));
                        }
                    }
                    let Some(item) = rows.get(index) else {
                        return;
                    };
                    if row.response().pressed() {
                        pressed_row.set(Some(index));
                    }
                    let row_hovered = row.response().hovered();
                    // Keep row text in lockstep with the CPUI selection set that paints the
                    // selected background: never let a stale selected index leave white text
                    // behind after the background has already moved to the new row.
                    let row_highlighted = row_mode && rendered_row_sel.contains(&index);
                    let row_bg = if uses_grid {
                        row_color_for(item.row_class)
                    } else {
                        row_color_for(item.row_class)
                            .or_else(|| (view.striped && index % 2 == 1).then_some(alt_color))
                    };
                    let cell_base_bg = row_bg.unwrap_or_else(|| {
                        if uses_grid && view.striped && index % 2 == 1 {
                            alt_color
                        } else {
                            table_surface
                        }
                    });
                    let hover_row_bg = selection_over(cell_base_bg, hover_overlay);
                    let name_cell_bg = (!row_highlighted
                        && row_class_has(item.row_class, "row-green-name"))
                    .then_some(running_color);
                    let icon = item.icon.and_then(|path| icons.get(path));
                    let col_count = columns.len();
                    let paint_row_bg = |ui: &mut Ui<'_>| {
                        if let Some(bg) = row_bg {
                            ui.container(
                                Style::row()
                                    .absolute()
                                    .left(-TABLE_HORIZONTAL_PADDING)
                                    .top(0.0)
                                    .w(strip_width)
                                    .h(row_h)
                                    .bg(bg),
                            );
                        }
                        if row_highlighted {
                            ui.container(
                                Style::row()
                                    .absolute()
                                    .left(-TABLE_HORIZONTAL_PADDING)
                                    .top(0.0)
                                    .w(strip_width)
                                    .h(row_h)
                                    .bg(row_selected_bg),
                            );
                        } else if row_hovered {
                            ui.container(
                                Style::row()
                                    .absolute()
                                    .left(-TABLE_HORIZONTAL_PADDING)
                                    .top(0.0)
                                    .w(strip_width)
                                    .h(row_h)
                                    .bg(hover_row_bg),
                            );
                        }
                    };
                    for col in 0..col_count {
                        let source = visible_sources[col];
                        let raw = item.cells.get(source).map(String::as_str).unwrap_or("");
                        let text = tr(raw);
                        let cell_sel = !row_mode && rendered_cell_sel.contains(&(index, col));
                        let selected_cell_bg =
                            cell_sel.then(|| selection_over(cell_base_bg, row_selected_bg));
                        let connect_left =
                            cell_sel && col > 0 && rendered_cell_sel.contains(&(index, col - 1));
                        let connect_right = cell_sel
                            && col + 1 < col_count
                            && rendered_cell_sel.contains(&(index, col + 1));
                        let cell_width = rendered_widths
                            .get(col)
                            .copied()
                            .filter(|width| *width >= 0.0)
                            .unwrap_or_else(|| {
                                view.cols
                                    .get(source)
                                    .map(|column| column.w.max(30.0))
                                    .unwrap_or(30.0)
                            });
                        let status_cell_bg = (!row_highlighted)
                            .then(|| status_color_for(item.row_class))
                            .flatten();
                        let signature_color = (!row_highlighted && !cell_sel)
                            .then(|| {
                                item.cell_classes
                                    .and_then(|classes| classes.get(source))
                                    .and_then(|class| class.as_deref())
                                    .and_then(signature::SignatureStatus::from_cell_class)
                                    .map(|status| {
                                        palette
                                            .get(status.color_index())
                                            .copied()
                                            .unwrap_or(palette[9])
                                    })
                            })
                            .flatten();
                        let text_color = if cell_sel || row_highlighted {
                            row_selected_fg
                        } else {
                            signature_color.unwrap_or(foreground)
                        };
                        let mut wrap_style = Style::row()
                            .w(cell_width)
                            .h(row_h)
                            .items_center()
                            .overflow_hidden();
                        if !cell_sel {
                            if source == 0
                                && let Some(bg) = name_cell_bg
                            {
                                wrap_style = wrap_style.bg(bg);
                            } else if let Some(bg) = status_cell_bg {
                                wrap_style = wrap_style.bg(bg);
                            }
                        }
                        if source == 0 {
                            row.cell(|ui| {
                                if col == 0 {
                                    paint_row_bg(ui);
                                }
                                if let Some(bg) = selected_cell_bg {
                                    selection_cell_background(ui, bg, connect_left, connect_right);
                                }
                                ui.container(wrap_style).children(|ui| {
                                    // �����������еĵ���ɫ�鱣����ѡ��/��ͣ���ǲ��·���
                                    // ��ͬɫϵ���㱣֤ѡ����������Ҳ��ѡ��ɫ���Ƕ����Ƿ�����ѹס��ɫ��
                                    if name_cell_bg.is_some() && !cell_sel {
                                        if row_highlighted {
                                            ui.container(
                                                Style::row()
                                                    .absolute()
                                                    .left(0.0)
                                                    .top(0.0)
                                                    .w_fill()
                                                    .h_fill()
                                                    .bg(row_selected_bg),
                                            );
                                        } else if row_hovered {
                                            ui.container(
                                                Style::row()
                                                    .absolute()
                                                    .left(0.0)
                                                    .top(0.0)
                                                    .w_fill()
                                                    .h_fill()
                                                    .bg(hover_overlay),
                                            );
                                        }
                                    }
                                    let indent_step = if view.tree_indent > 0.0 {
                                        view.tree_indent
                                    } else {
                                        15.0
                                    };
                                    let has_icon =
                                        view.icon_col.unwrap_or(0) == 0 && icon.is_some();
                                    let has_check = item.check.is_some();
                                    let fixed_content = 16.0
                                        + 4.0
                                        + if has_check { 16.0 + 4.0 } else { 0.0 }
                                        + if has_icon { 22.0 + 4.0 } else { 0.0 }
                                        + 16.0;
                                    let indent = clamped_tree_indent(
                                        item.depth,
                                        indent_step,
                                        cell_width,
                                        fixed_content,
                                    );
                                    ui.row()
                                        .h_fill()
                                        .w_fill()
                                        .pl(indent)
                                        .gap(4)
                                        .items_center()
                                        .children(|ui| {
                                            if item.has_children {
                                                let arrow =
                                                    if item.expanded { "▾" } else { "▸" };
                                                let arrow_font = Font::ui(11.0);
                                                let arrow_response = ui
                                                    .canvas(16.0, 16.0)
                                                    .pointer_events_none()
                                                    .rounded(3.0)
                                                    .paint(move |p| {
                                                        let (w, h) = p.size();
                                                        let (w, h) = (w.max(16.0), h.max(16.0));
                                                        let text_w = p.measure(arrow_font, arrow);
                                                        p.text(
                                                            arrow_font,
                                                            (
                                                                (w - text_w) / 2.0,
                                                                (h - arrow_font.size) / 2.0,
                                                            ),
                                                            arrow,
                                                            text_color,
                                                        );
                                                    });
                                                let arrow_hit = !menu_open
                                                    && pointer_pos.is_some_and(|(px, py)| {
                                                        arrow_response.rect().contains(px, py)
                                                    });
                                                if arrow_hit && ui.input().pressed {
                                                    toggles.push(item.id.clone());
                                                    child_pressed.set(true);
                                                }
                                            } else {
                                                ui.container(Style::row().w(16.0).h(16.0));
                                            }
                                            if let Some(checked) = item.check {
                                                let check_size = 16.0f32;
                                                let theme_accent = ui.theme().accent;
                                                let theme_accent_fg = ui.theme().accent_foreground;
                                                let theme_surface = ui.theme().surface;
                                                let theme_border = ui.theme().border_strong;
                                                let check_bg = if checked {
                                                    theme_accent
                                                } else {
                                                    theme_surface
                                                };
                                                let check_border = if checked {
                                                    theme_accent
                                                } else {
                                                    theme_border
                                                };
                                                let check_response = ui
                                                    .canvas(check_size, check_size)
                                                    .pointer_events_none()
                                                    .rounded(3.0)
                                                    .paint(move |p| {
                                                        let (w, h) = p.size();
                                                        let (w, h) = (
                                                            if w > 0.0 { w } else { check_size },
                                                            if h > 0.0 { h } else { check_size },
                                                        );
                                                        p.rounded(
                                                            Rect::new(0.0, 0.0, w, h),
                                                            3.0,
                                                            check_border,
                                                        );
                                                        p.rounded(
                                                            Rect::new(
                                                                1.0,
                                                                1.0,
                                                                (w - 2.0).max(0.0),
                                                                (h - 2.0).max(0.0),
                                                            ),
                                                            2.0,
                                                            check_bg,
                                                        );
                                                        if checked {
                                                            let font = Font::ui(11.0);
                                                            let glyph_w = p.measure(font, "✓");
                                                            p.text(
                                                                font,
                                                                (
                                                                    (w - glyph_w) / 2.0,
                                                                    (h - font.size) / 2.0,
                                                                ),
                                                                "✓",
                                                                theme_accent_fg,
                                                            );
                                                        }
                                                    });
                                                let check_hit = !menu_open
                                                    && pointer_pos.is_some_and(|(px, py)| {
                                                        check_response.rect().contains(px, py)
                                                    });
                                                if check_hit && ui.input().pressed {
                                                    check_toggles.push((item.id.clone(), !checked));
                                                    child_pressed.set(true);
                                                }
                                            }
                                            if view.icon_col.unwrap_or(0) == 0
                                                && let Some(bitmap) = icon.as_ref()
                                            {
                                                let icon_size = 22.0;
                                                ui.image(bitmap).size(icon_size, icon_size);
                                            }
                                            if item.check_col == Some(0) {
                                                ui.text(if text == "1" || text == "✓" {
                                                    "☑"
                                                } else {
                                                    "☐"
                                                })
                                                .text_color(text_color);
                                            } else {
                                                ui.text(text)
                                                    .truncate()
                                                    .w_fill()
                                                    .text_color(text_color);
                                            }
                                        });
                                });
                            });
                        } else {
                            let is_icon_col = view.icon_col == Some(source) && icon.is_some();
                            let is_check = item.check_col == Some(source);
                            let is_mono = mono_flags.get(col).copied().unwrap_or(false);
                            row.cell(|ui| {
                                if col == 0 {
                                    paint_row_bg(ui);
                                }
                                if let Some(bg) = selected_cell_bg {
                                    selection_cell_background(ui, bg, connect_left, connect_right);
                                }
                                ui.container(wrap_style).children(|ui| {
                                    if is_icon_col || is_check {
                                        ui.row().h_fill().gap(4).items_center().children(|ui| {
                                            if is_icon_col {
                                                if let Some(bitmap) = icon.as_ref() {
                                                    let icon_size = 22.0;
                                                    ui.image(bitmap).size(icon_size, icon_size);
                                                }
                                            }
                                            if is_check {
                                                ui.text(if text == "1" || text == "✓" {
                                                    "☑"
                                                } else {
                                                    "☐"
                                                })
                                                .text_color(text_color);
                                            } else {
                                                ui.text(text).truncate().text_color(text_color);
                                            }
                                        });
                                    } else if is_mono {
                                        ui.text(text).mono().truncate().text_color(text_color);
                                    } else {
                                        ui.text(text).truncate().text_color(text_color);
                                    }
                                });
                            });
                        }
                    }
                });
                if table.sort_changed() || hidden_sort {
                    sort = column_state.sort_from_display(table_sort);
                    sort_changed = true;
                }
                let header_clicked = header_secondary_clicked(ui, &table, row_h);
                header_hit = header_clicked;
                header_table_response = Some(table);
                if table.response().changed() {
                    // A manual choice cancels any programmatic selection still waiting for a row.
                    self.pending_table_select.remove(host);
                    self.pending_table_scroll.remove(host);
                }
                if table.response().focused() && table.response().changed() {
                    // 过滤生效后用户又手动选择了表项：丢弃过滤前的选中记录。
                    self.filter_selection_before.remove(host);
                }
                let scroll_host = format!("table:{host}");
                self.sync_scroll_position_if(
                    ui,
                    &scroll_host,
                    &table.response(),
                    pending_scroll_row.is_none(),
                );
                if let Some(index) = scroll_target_row
                    && let Some(metrics) = ui.scroll_metrics(&table.response())
                    && metrics.viewport > 0.0
                {
                    let visible = (metrics.viewport / row_h).floor().max(1.0) as usize;
                    let lead = ((visible as f32) * 0.4).floor() as usize;
                    let top = index.saturating_sub(lead);
                    ui.set_top_row(&table.response(), top, 0.0);
                    self.pending_table_scroll.remove(host);
                }
                self.register_table_response(ui, host, &table.response());
                self.update_table_gutter(ui, &width_key, &table.response());
                // [OpenSysView cpui extension] 菜单打开期间暂停底层拖拽/点击选择，防止菜单点击穿透。
                let menu_was_open = ui.context_menu_open() || menu_open;
                let pointer_in_table = pointer_pos.is_some_and(|(px, py)| {
                    let rect = table.response().rect();
                    px >= rect.x && px <= rect.x + rect.w && py >= rect.y && py <= rect.y + rect.h
                });
                if pointer_in_table
                    && !menu_was_open
                    && (ui.input().pressed || ui.input().secondary)
                {
                    ui.focus(&table.response());
                }
                let pointer_row_idx = if menu_was_open || !pointer_in_table {
                    None
                } else {
                    pointer_row.get()
                };
                // [OpenSysView cpui extension] 点击表体空白处清除选择；表头区域不按空白处理。
                let pointer_blank = !menu_was_open
                    && pointer_in_table
                    && pointer_row_idx.is_none()
                    && pointer_pos.is_some_and(|(_, py)| {
                        py > table_header_bottom(table.response().rect(), row_h)
                    });
                if row_mode {
                    selected = cpui_selected;
                } else if cpui_selected.is_some() {
                    selected = cpui_selected;
                }
                if child_pressed.get() {
                    // 复选框/展开箭头是行内控件，点击它们不改动当前行/单元格选择。
                    selected = selected_before;
                    row_selection = rendered_row_sel.clone();
                    cell_selection = rendered_cell_sel.clone();
                }
                if row_mode {
                    let mut anchor = ui.local_mut(
                        ("table_row_drag", host.to_owned()),
                        || None::<usize>,
                        |value| *value,
                    );
                    if !menu_was_open
                        && !child_pressed.get()
                        && ui.input().pressed
                        && !ui.input().command
                        && !ui.input().shift
                    {
                        if let Some(row) = pressed_row.get() {
                            anchor = Some(row);
                            row_selection.clear();
                            row_selection.insert(row);
                            // Update the primary selected index in the same frame as the CPUI
                            // selection set; otherwise the old row keeps selected-color text
                            // without a background until the click release arrives.
                            selected = Some(row);
                        } else {
                            anchor = None;
                            if pointer_blank {
                                row_selection.clear();
                                ui.request_repaint();
                            }
                        }
                    } else if ui.input().down {
                        if let Some(start) = anchor
                            && let Some(row) = pointer_row_idx
                        {
                            fill_row_range(&mut row_selection, start, row);
                        }
                    } else if let Some(start) = anchor {
                        if let Some(row) = pointer_row_idx {
                            fill_row_range(&mut row_selection, start, row);
                        }
                        anchor = None;
                    }
                    if !ui.input().down && !ui.input().pressed {
                        anchor = None;
                    }
                    ui.local_mut(
                        ("table_row_drag", host.to_owned()),
                        || None::<usize>,
                        |value| *value = anchor,
                    );
                    if table.sort_changed() {
                        row_selection.clear();
                    }
                    let row_keys: Vec<String> = row_selection
                        .iter()
                        .filter_map(|index| rows.selection_id(*index))
                        .collect();
                    self.table_row_selection_keys
                        .insert(host.to_owned(), row_keys);
                    self.table_row_selection
                        .insert(host.to_owned(), row_selection);
                } else {
                    if pointer_blank && ui.input().pressed && !menu_was_open {
                        cell_selection.clear();
                        ui.request_repaint();
                    }
                    if table.sort_changed() {
                        cell_selection.clear();
                    }
                    self.table_cell_selection
                        .insert(host.to_owned(), cell_selection);
                }
                if table_key == "resources"
                    && let Some(index) = selected
                    && let Some(row) = rows.get(index)
                {
                    let mut root_cells: Option<Vec<String>> = None;
                    let mut root_meta = None;
                    let mut id_meta = None;
                    for candidate_index in 0..=index {
                        let Some(candidate) = rows.get(candidate_index) else {
                            continue;
                        };
                        match candidate.depth {
                            0 => {
                                root_cells = Some(candidate.cells.to_vec());
                                root_meta = candidate.resource.cloned();
                                id_meta = None;
                            }
                            1 => id_meta = candidate.resource.cloned(),
                            _ => {}
                        }
                    }
                    self.select_resource_row(
                        row.cells,
                        root_cells.as_deref(),
                        root_meta.as_ref(),
                        id_meta.as_ref(),
                        row.resource,
                    );
                }
                if matches!(table_key.as_str(), "importTable" | "reloc")
                    && (ui.input().pressed || ui.input().secondary)
                    && pointer_row_idx.is_some()
                {
                    let lower_host = if table_key == "importTable" {
                        "table-importFuncs"
                    } else {
                        "table-relocItems"
                    };
                    self.table_cell_selection
                        .insert(lower_host.to_owned(), BTreeSet::new());
                    self.table_row_selection.remove(lower_host);
                    self.table_selected.remove(lower_host);
                    ui.local_mut(
                        ("table_cell_drag", lower_host.to_owned()),
                        || None::<(usize, usize)>,
                        |value| *value = None,
                    );
                    if let Some(original) = pointer_row_idx
                        .and_then(|flat_index| rows.get(flat_index))
                        .and_then(|row| row.id.parse::<usize>().ok())
                    {
                        if table_key == "importTable" {
                            if self.import_selected != Some(original) {
                                self.import_selected = Some(original);
                                self.refresh_import_funcs();
                                ui.request_repaint();
                            }
                        } else if self.reloc_selected != Some(original) {
                            self.reloc_selected = Some(original);
                            self.refresh_reloc_items();
                            ui.request_repaint();
                        }
                    }
                }
                if matches!(table_key.as_str(), "importFuncs" | "relocItems")
                    && (ui.input().pressed || ui.input().secondary)
                    && pointer_row_idx.is_some()
                {
                    let upper_host = if table_key == "importFuncs" {
                        "table-import"
                    } else {
                        "table-reloc"
                    };
                    self.table_cell_selection
                        .insert(upper_host.to_owned(), BTreeSet::new());
                    self.table_row_selection.remove(upper_host);
                    self.table_selected.remove(upper_host);
                    ui.local_mut(
                        ("table_cell_drag", upper_host.to_owned()),
                        || None::<(usize, usize)>,
                        |value| *value = None,
                    );
                    ui.request_repaint();
                }
                if table.response().secondary_clicked()
                    && let Some((_, col)) = pointer_pos.and_then(|at| ui.table_cell_at(&table, at))
                {
                    ui.local_mut(
                        ("table_ctx_col", host.to_owned()),
                        || 0usize,
                        |slot| {
                            *slot = visible_sources.get(col).copied().unwrap_or(0);
                        },
                    );
                }
                let ctx_col =
                    ui.local_mut(("table_ctx_col", host.to_owned()), || 0usize, |slot| *slot);

                self.table_sort.insert(width_key.clone(), sort);
                if table.sort_changed() {
                    self.table_selected.insert(host.to_owned(), None);
                    self.table_selected_key.remove(host);
                    self.table_row_selection.remove(host);
                    self.table_cell_selection.remove(host);
                    self.note_selected_row_key(host, None);
                } else {
                    self.table_selected.insert(host.to_owned(), selected);
                    let selected_key = selected.and_then(|index| rows.selection_id(index));
                    if let Some(key) = selected_key.clone() {
                        self.table_selected_key.insert(host.to_owned(), key);
                    } else {
                        self.table_selected_key.remove(host);
                    }
                    self.note_selected_row_key(host, selected_key);
                }
                let sort_changed_now = table.sort_changed();
                if sort_changed_now
                    || pending_filter_return.is_some()
                    || pending_scroll_row.is_some()
                    || scroll_target_row.is_some()
                {
                    self.table_view_anchors.remove(host);
                } else if let Some(metrics) = ui.scroll_metrics(&table.response())
                    && metrics.viewport > 0.0
                    && !rows.is_empty()
                {
                    let offset = ui.scroll_offset(&table.response());
                    let top_index = ((offset / row_h).floor() as usize).min(rows.len() - 1);
                    let visible_rows = ((metrics.viewport / row_h).ceil() as usize + 2).max(1);
                    let in_view =
                        |index: usize| index >= top_index && index < top_index + visible_rows;
                    let anchor = if let Some(index) = selected.filter(|index| in_view(*index)) {
                        rows.selection_id(index).map(|key| (key, index))
                    } else if offset > 0.5 {
                        rows.selection_id(top_index).map(|key| (key, top_index))
                    } else {
                        None
                    };
                    if let Some(anchor) = anchor {
                        self.table_view_anchors.insert(host.to_owned(), anchor);
                    } else {
                        self.table_view_anchors.remove(host);
                    }
                } else {
                    self.table_view_anchors.remove(host);
                }
                if !toggles.is_empty() {
                    let entry = self.table_collapsed.entry(host.to_owned()).or_default();
                    for id in toggles {
                        if !entry.remove(&id) {
                            entry.insert(id);
                        }
                    }
                    // Rows were already flattened with the previous expansion state;
                    // repaint immediately so the toggle takes effect on the next frame.
                    ui.request_repaint();
                }
                if !check_toggles.is_empty() {
                    for (id, enabled) in check_toggles {
                        self.handle_table_check_toggle(&id, enabled);
                    }
                    ui.request_repaint();
                }

                // 右键菜单打开后指针移到菜单上，表格不再 hover 当前行；此时回退到
                // 右键选中的行，避免菜单动作误报“未选择表项”。
                let menu_row = table.hovered().and_then(|i| rows.get(i)).or_else(|| {
                    if row_mode {
                        selected.and_then(|i| rows.get(i))
                    } else {
                        None
                    }
                });
                let menu_row_key = menu_row.as_ref().map(|r| r.id.clone());
                let menu_row_cells = menu_row.as_ref().map(|r| r.cells.to_vec());
                let activated = table
                    .activated()
                    .and_then(|i| rows.get(i))
                    .map(|r| (r.id.clone(), r.cells.to_vec()));
                let mut menu_key = view.menu.filter(|m| !m.is_empty()).unwrap_or("").to_owned();
                if menu_key == "mod_search" {
                    let is_mod = self
                        .table_selected
                        .get(host)
                        .copied()
                        .flatten()
                        .and_then(|i| rows.get(i))
                        .and_then(|r| r.cells.get(2))
                        .is_some_and(|t| t == "Module");
                    if is_mod {
                        menu_key = "mod_search_module".to_owned();
                    }
                }
                let mut menu_shortcut_handled = false;
                if table.response().focused() && !ui.context_menu_open() && !menu_key.is_empty() {
                    let selected = self
                        .table_selected
                        .get(host)
                        .copied()
                        .flatten()
                        .and_then(|index| rows.get(index));
                    let selected_id = selected.as_ref().map(|row| row.id.clone());
                    let selected_cells = selected.as_ref().map(|row| row.cells);
                    if self.dispatch_table_menu_shortcuts(
                        ui,
                        host,
                        &menu_key,
                        selected_id.as_deref(),
                        selected_cells,
                        ctx_col,
                        rows.is_empty(),
                    ) {
                        menu_shortcut_handled = true;
                        ui.request_repaint();
                    }
                }
                // 控件特有快捷键（选区复制）放在通用菜单快捷键注册之后。
                if !menu_shortcut_handled
                    && table.response().focused()
                    && !ui.context_menu_open()
                    && ui.shortcut_pressed(Shortcut::command('c'))
                {
                    let mut lines: Vec<String> = Vec::new();
                    if row_mode {
                        if let Some(set) = self.table_row_selection.get(host) {
                            let mut picked: Vec<usize> = set.iter().copied().collect();
                            picked.sort_unstable();
                            for row_index in picked {
                                if let Some(row) = rows.get(row_index) {
                                    lines.push(
                                        visible_sources
                                            .iter()
                                            .filter_map(|&source| row.cells.get(source))
                                            .map(String::as_str)
                                            .collect::<Vec<_>>()
                                            .join("\t"),
                                    );
                                }
                            }
                        }
                    } else if let Some(set) = self.table_cell_selection.get(host) {
                        let mut row_indices: BTreeSet<usize> =
                            set.iter().map(|(row_index, _)| *row_index).collect();
                        for row_index in std::mem::take(&mut row_indices) {
                            if let Some(row) = rows.get(row_index) {
                                let mut cols: Vec<usize> = set
                                    .iter()
                                    .filter(|(r, _)| *r == row_index)
                                    .map(|(_, col)| *col)
                                    .collect();
                                cols.sort_unstable();
                                lines.push(
                                    cols.iter()
                                        .filter_map(|col| {
                                            visible_sources
                                                .get(*col)
                                                .and_then(|source| row.cells.get(*source))
                                        })
                                        .map(String::as_str)
                                        .collect::<Vec<_>>()
                                        .join("\t"),
                                );
                            }
                        }
                    }
                    if !lines.is_empty() {
                        ui.copy_text(lines.join("\n"));
                        self.toast =
                            Some(ToastMessage::info(t!("copied_to_clipboard").to_string()));
                    }
                }
                if !header_clicked && !menu_key.is_empty() {
                    let label = menu::context_menu_spec_lazy(ui, &table.response(), || {
                        let ctx = TableMenuContext {
                            menu_key: &menu_key,
                            cells: menu_row_cells.as_deref(),
                            rows_empty: rows.is_empty(),
                            empty_table: false,
                        };
                        self.table_menu_spec(&ctx)
                    });
                    if let Some(label) = label {
                        self.handle_table_ctx(
                            ui,
                            host,
                            &menu_key,
                            &label,
                            menu_row_key.as_deref(),
                            menu_row_cells.as_deref(),
                            ctx_col,
                        );
                    }
                }
                let had_selection = if row_mode {
                    self.table_row_selection
                        .get(host)
                        .is_some_and(|selection| !selection.is_empty())
                } else {
                    self.table_cell_selection
                        .get(host)
                        .is_some_and(|selection| !selection.is_empty())
                };
                // [OpenSysView cpui extension] 焦点转到另一个面板/控件时保留已有选中行，
                // 只清理拖拽锚点；主从表或多列表格的选择状态互不干扰。
                if table.response().lost_focus() && !ui.context_menu_open() {
                    if row_mode {
                        ui.local_mut(
                            ("table_row_drag", host.to_owned()),
                            || None::<usize>,
                            |value| *value = None,
                        );
                    } else {
                        ui.local_mut(
                            ("table_cell_drag", host.to_owned()),
                            || None::<(usize, usize)>,
                            |value| *value = None,
                        );
                    }
                } else if ui.input().pressed
                    && !pointer_in_table
                    && !ui.context_menu_open()
                    && had_selection
                {
                    ui.request_repaint();
                }
                if let Some((key, cells)) = activated {
                    self.handle_table_activate(ui, host, &menu_key, Some(&key), &cells);
                }
            }
        });
        let columns_changed = column_state.finish(self, &widths);
        if columns_changed || sort_changed {
            self.save_config();
        }
        if let Some(response) = header_table_response {
            let effective_widths: Vec<f32> = visible_sources
                .iter()
                .enumerate()
                .map(|(display, &source)| {
                    widths
                        .get(display)
                        .copied()
                        .filter(|width| *width >= 0.0)
                        .unwrap_or_else(|| view.cols[source].w.max(30.0))
                })
                .collect();
            self.handle_header_context_menu(
                ui,
                &width_key,
                view.cols,
                &response,
                &visible_sources,
                &effective_widths,
                false,
                true,
                header_hit,
            );
        }
        let mut headers: Vec<(usize, String)> = visible_sources
            .iter()
            .map(|&source| (source, tr(&view.cols[source].t).into_owned()))
            .collect();
        let filter_type = self.table_filter_type.get(host).copied().unwrap_or(0);
        if filter_type > 0
            && !visible_sources.contains(&(filter_type - 1))
            && let Some(col) = view.cols.get(filter_type - 1)
        {
            headers.push((
                filter_type - 1,
                format!("{} ({})", tr(&col.t), t!("hidden_column")),
            ));
        }
        let filtered_count = match &rows {
            FlatRows::Tree { rows, .. } => rows.iter().filter(|row| row.depth == 0).count(),
            _ => rows.len(),
        };
        self.table_filtered_count
            .insert(host.to_owned(), filtered_count);
        self.table_filter_headers
            .insert(host.to_owned(), headers.clone());
        if show_filter {
            self.table_filter_bar(ui, host, &width_key, filtered_count, &headers);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contiguous_selected_cells_fill_the_column_gap() {
        struct Harness {
            app: App,
            table: crate::domain::process_details::DetailTable,
        }
        impl cpui::App for Harness {
            fn ui(&mut self, ui: &mut Ui<'_>) {
                self.app
                    .detail_table_grid(ui, "test-grid", &self.table, None, false);
            }
        }
        let mut app = App::default();
        app.table_cell_selection.insert(
            "test-grid".to_owned(),
            (1..7).flat_map(|row| [(row, 0), (row, 1)]).collect(),
        );
        let mut table = crate::domain::process_details::DetailTable::new(
            &[("值", 500.0), ("名称", 260.0)],
            &[],
        );
        for index in 0..10 {
            table.push(vec![format!("value {index}"), format!("name {index}")]);
        }
        let Ok(mut target) = cpui::Offscreen::new(900.0, 500.0, 1.0) else {
            return;
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut harness = Harness { app, table };
        ctx.frame(&mut target, &mut harness);
        ctx.frame(&mut target, &mut harness);
        let snap = target.snapshot();
        let gap_x = TABLE_HORIZONTAL_PADDING + 500.0 + TABLE_COLUMN_GAP / 2.0;
        let gap_filled = (20..200)
            .filter(|&y| {
                let p = snap.pixels[y * snap.width as usize + gap_x as usize];
                let r = (p >> 16) & 0xff;
                let g = (p >> 8) & 0xff;
                let b = p & 0xff;
                !(r > 245 && g > 245 && b > 245)
            })
            .count();
        assert!(
            gap_filled >= 100,
            "gap between selected cells stayed empty: {gap_filled}"
        );
    }

    #[test]
    fn selection_over_blends_selection_onto_cell_base() {
        let base = Color::hex(0xffffff);
        let half = selection_over(base, Color::hex(0xff0000).alpha(0.5));
        assert_eq!(half.a, 1.0);
        assert!((half.r - 1.0).abs() < 0.01);
        assert!((half.g - 0.5).abs() < 0.01);
        assert!((half.b - 0.5).abs() < 0.01);
        let opaque = selection_over(base, Color::hex(0x102030));
        assert!((opaque.r - Color::hex(0x102030).r).abs() < 0.001);
    }
}
