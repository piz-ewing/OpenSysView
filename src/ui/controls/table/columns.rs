use super::*;

use cpui::{Key, Place, Sort, TableResponse};
use std::collections::HashSet;

use crate::domain::table_columns::{TableColumnsConfig, column_ids_for};
use crate::ui::windows::{ChooseColumnsState, ColumnChoice, PageDialog};

pub(crate) struct TableColumnState {
    pub(crate) layout_key: String,
    pub(crate) ids: Vec<String>,
    pub(crate) config: TableColumnsConfig,
    pub(crate) visible: Vec<usize>,
    original: TableColumnsConfig,
    had_config: bool,
}

impl TableColumnState {
    pub(crate) fn take(app: &mut App, layout_key: &str, count: usize) -> Self {
        let ids = column_ids_for(layout_key, count);
        let stored = app.table_columns.get(layout_key).cloned();
        let had_config = stored.is_some();
        let original = stored.unwrap_or_else(|| TableColumnsConfig::for_columns(&ids));
        let mut config = original.clone();
        config.normalize(&ids);
        let visible = config.visible_indices(&ids);
        Self {
            layout_key: layout_key.to_owned(),
            ids,
            config,
            visible,
            original,
            had_config,
        }
    }

    pub(crate) fn initial_widths(&self) -> Vec<f32> {
        self.visible
            .iter()
            .map(|&source| {
                self.config
                    .widths
                    .get(&self.ids[source])
                    .copied()
                    .unwrap_or(-1.0)
            })
            .collect()
    }

    pub(crate) fn len(&self) -> usize {
        self.visible.len()
    }

    pub(crate) fn source(&self, display: usize) -> usize {
        self.visible[display]
    }

    pub(crate) fn display_of_source(&self, source: usize) -> Option<usize> {
        self.visible.iter().position(|&item| item == source)
    }

    pub(crate) fn sort_to_display(&self, sort: Option<Sort>) -> Option<Sort> {
        sort.and_then(|sort| {
            self.display_of_source(sort.column)
                .map(|column| Sort { column, ..sort })
        })
    }

    pub(crate) fn sort_from_display(&self, sort: Option<Sort>) -> Option<Sort> {
        sort.and_then(|sort| {
            self.visible
                .get(sort.column)
                .map(|&column| Sort { column, ..sort })
        })
    }

    pub(crate) fn finish(mut self, app: &mut App, widths: &[f32]) -> bool {
        for (display, &source) in self.visible.iter().enumerate() {
            let id = &self.ids[source];
            let width = widths.get(display).copied().unwrap_or(-1.0);
            if width.is_finite() && width > 0.0 {
                self.config.widths.insert(id.clone(), width);
            } else {
                self.config.widths.remove(id);
            }
        }
        let changed = self.original != self.config;
        if changed || self.had_config {
            app.table_columns.insert(self.layout_key, self.config);
        }
        changed
    }
}

pub(crate) fn column_choices(layout_key: &str, cols: &[Col]) -> Vec<ColumnChoice> {
    column_ids_for(layout_key, cols.len())
        .into_iter()
        .zip(cols.iter())
        .map(|(id, col)| ColumnChoice {
            id,
            label: tr(&col.t).into_owned(),
        })
        .collect()
}

pub(crate) fn visible_column_sources(app: &App, layout_key: &str, count: usize) -> Vec<usize> {
    let ids = column_ids_for(layout_key, count);
    let mut config = app
        .table_columns
        .get(layout_key)
        .cloned()
        .unwrap_or_else(|| TableColumnsConfig::for_columns(&ids));
    config.normalize(&ids);
    config.visible_indices(&ids)
}

pub(crate) fn header_secondary_clicked(
    ui: &Ui<'_>,
    table: &TableResponse,
    row_height: f32,
) -> bool {
    if !ui.input().secondary || table.hovered().is_some() {
        return false;
    }
    let Some((px, py)) = ui.pointer() else {
        return false;
    };
    let rect = table.response().rect();
    px >= rect.x
        && px <= rect.x + rect.w
        && py >= rect.y
        && py <= super::table_header_bottom(rect, row_height)
}

pub(crate) fn header_column_at(
    ui: &Ui<'_>,
    table: &TableResponse,
    widths: &[f32],
    fill_last: bool,
) -> Option<usize> {
    let (pointer_x, _) = ui.pointer()?;
    let rect = table.response().rect();
    if pointer_x < rect.x || pointer_x > rect.x + rect.w {
        return None;
    }
    let scroll = ui.scroll_offset_x(&table.response());
    let mut x = rect.x + 1.0 + TABLE_HORIZONTAL_PADDING - scroll;
    let last = widths.len().saturating_sub(1);
    for (index, &width) in widths.iter().enumerate() {
        let width = width.max(1.0);
        if pointer_x >= x && pointer_x < x + width {
            return Some(index);
        }
        if fill_last && index == last && pointer_x >= x && pointer_x <= rect.x + rect.w {
            return Some(index);
        }
        x += width + TABLE_COLUMN_GAP;
    }
    None
}

#[derive(Default)]
struct HeaderColumnMenuState {
    open: bool,
    target: Option<usize>,
    at: (f32, f32),
}

fn header_menu_item(ui: &mut Ui<'_>, label: &str, enabled: bool) -> bool {
    let theme = ui.theme();
    let foreground = if enabled {
        theme.foreground
    } else {
        theme.muted_foreground
    };
    let style = Style::row()
        .w_fill()
        .h(28.0)
        .px(8.0)
        .items_center()
        .rounded(theme.radius_sm);
    let (_, response) = if enabled {
        ui.container(style)
            .hover(move |style| style.bg(theme.accent.alpha(0.14)))
            .children_with_response(|ui| {
                ui.text(label).truncate().text_color(foreground);
            })
    } else {
        ui.container(style).children_with_response(|ui| {
            ui.text(label).truncate().text_color(foreground);
        })
    };
    enabled && response.clicked()
}

impl App {
    pub(crate) fn project_host_table(
        &self,
        host: &str,
        headers: Vec<String>,
        rows: Vec<Vec<String>>,
    ) -> (Vec<String>, Vec<Vec<String>>) {
        let visible = visible_column_sources(self, &table_layout_key(host), headers.len());
        let headers = visible
            .iter()
            .filter_map(|&source| headers.get(source).cloned())
            .collect();
        let rows = rows
            .into_iter()
            .map(|row| {
                visible
                    .iter()
                    .filter_map(|&source| row.get(source).cloned())
                    .collect()
            })
            .collect();
        (headers, rows)
    }

    pub(crate) fn project_host_row_text(&self, host: &str, cells: &[String]) -> String {
        let visible = visible_column_sources(self, &table_layout_key(host), cells.len());
        visible
            .iter()
            .filter_map(|&source| cells.get(source))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\t")
    }

    pub(crate) fn handle_header_context_menu(
        &mut self,
        ui: &mut Ui<'_>,
        layout_key: &str,
        cols: &[Col],
        table: &TableResponse,
        visible_sources: &[usize],
        widths: &[f32],
        fill_last: bool,
        show_header: bool,
        header_hit: bool,
    ) -> bool {
        let key = ("header_column_menu", layout_key.to_owned());
        let mut menu = ui.local_mut(key.clone(), HeaderColumnMenuState::default, std::mem::take);
        let was_open = menu.open;
        if show_header && header_hit && !was_open {
            menu.open = true;
            menu.target = header_column_at(ui, table, widths, fill_last)
                .and_then(|display| visible_sources.get(display).copied());
            menu.at = ui.pointer().unwrap_or((0.0, 0.0));
        }
        if menu.open {
            let mut close = false;
            let mut choose = false;
            let mut hide = false;
            if ui.take_key(Key::Escape) {
                close = true;
            }
            let (window_width, window_height) = ui.window_size();
            let theme = ui.theme();
            let (_, scrim) = ui
                .overlay(Place::At(0.0, 0.0))
                .w(window_width)
                .h(window_height)
                .bg(theme.surface.alpha(0.0))
                .children_with_response(|_| {});
            if scrim.clicked() || scrim.secondary_clicked() {
                close = true;
            }
            let menu_width = 180.0;
            let menu_height = 66.0;
            let x = menu.at.0.min((window_width - menu_width).max(0.0)).max(0.0);
            let y = menu
                .at
                .1
                .min((window_height - menu_height).max(0.0))
                .max(0.0);
            let can_hide = menu.target.is_some() && visible_sources.len() > 1;
            ui.overlay(Place::At(x, y))
                .w(menu_width)
                .p(4.0)
                .gap(2.0)
                .bg_surface()
                .bordered()
                .rounded_md()
                .shadow_sm()
                .children(|ui| {
                    if header_menu_item(ui, &t!("choose_columns").to_string(), true) {
                        choose = true;
                    }
                    if header_menu_item(ui, &t!("hide_column_menu").to_string(), can_hide) {
                        hide = true;
                    }
                });
            if choose {
                close = true;
                self.open_column_chooser(ui, layout_key, cols);
            }
            if hide {
                close = true;
                if let Some(source) = menu.target {
                    self.hide_table_column(layout_key, cols, source);
                }
            }
            if close {
                menu.open = false;
                menu.target = None;
            }
        }
        ui.local_mut(key, HeaderColumnMenuState::default, |slot| *slot = menu);
        header_hit || was_open
    }

    pub(crate) fn hide_table_column(&mut self, layout_key: &str, cols: &[Col], source: usize) {
        let choices = column_choices(layout_key, cols);
        let ids: Vec<String> = choices.iter().map(|choice| choice.id.clone()).collect();
        let mut config = self
            .table_columns
            .get(layout_key)
            .cloned()
            .unwrap_or_else(|| TableColumnsConfig::for_columns(&ids));
        config.normalize(&ids);
        if let Some(id) = ids.get(source).cloned()
            && config.hide(&ids, &id)
        {
            self.apply_table_columns_config(layout_key, &choices, config);
        }
    }

    pub(crate) fn open_column_chooser(&mut self, ui: &mut Ui<'_>, layout_key: &str, cols: &[Col]) {
        if ui.context_menu_open()
            || self.pending_dialog.is_some()
            || self.page_dialogs.contains_key(&ui.window())
        {
            return;
        }
        let choices = column_choices(layout_key, cols);
        let ids: Vec<String> = choices.iter().map(|choice| choice.id.clone()).collect();
        let mut config = self
            .table_columns
            .get(layout_key)
            .cloned()
            .unwrap_or_else(|| TableColumnsConfig::for_columns(&ids));
        config.normalize(&ids);
        let state = ChooseColumnsState::new(layout_key, choices, config);
        self.open_page_dialog(
            ui,
            t!("choose_columns").to_string(),
            PageDialog::ChooseColumns(Box::new(state)),
        );
    }

    pub(crate) fn apply_table_columns_config(
        &mut self,
        layout_key: &str,
        columns: &[ColumnChoice],
        mut config: TableColumnsConfig,
    ) {
        let ids: Vec<String> = columns.iter().map(|column| column.id.clone()).collect();
        config.normalize(&ids);
        let visible: HashSet<&str> = config.order.iter().map(String::as_str).collect();
        if layout_key == "process" {
            if let Some(sort) = self.proc_sort
                && ids
                    .get(sort.column)
                    .is_none_or(|id| !visible.contains(id.as_str()))
            {
                self.proc_sort = None;
            }
        } else if let Some(Some(sort)) = self.table_sort.get(layout_key).copied()
            && ids
                .get(sort.column)
                .is_none_or(|id| !visible.contains(id.as_str()))
        {
            self.table_sort.insert(layout_key.to_owned(), None);
        }
        let existing = self.table_columns.get(layout_key);
        let is_default = config == TableColumnsConfig::for_columns(&ids);
        let changed = existing != Some(&config) && !(existing.is_none() && is_default);
        if !(existing.is_none() && is_default) {
            self.table_columns.insert(layout_key.to_owned(), config);
        }
        if changed {
            self.save_config();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn column_state_maps_sources_sorts_and_widths_by_id() {
        let mut app = App::default();
        app.table_columns.insert(
            "process".into(),
            TableColumnsConfig {
                order: vec!["pid".into(), "name".into(), "memory".into()],
                hidden: vec!["path".into()],
                widths: HashMap::from([("pid".into(), 90.0), ("path".into(), 380.0)]),
            },
        );
        let state = TableColumnState::take(&mut app, "process", 22);
        assert_eq!(state.visible[..3], [1, 0, 4]);
        assert_eq!(state.display_of_source(0), Some(1));
        assert_eq!(state.display_of_source(13), None);
        assert_eq!(
            state
                .sort_to_display(Some(Sort::ascending(4)))
                .unwrap()
                .column,
            2
        );
        assert_eq!(
            state
                .sort_from_display(Some(Sort::ascending(2)))
                .unwrap()
                .column,
            4
        );
        assert!(state.sort_to_display(Some(Sort::ascending(13))).is_none());
        let initial = state.initial_widths();
        assert_eq!(initial[0], 90.0);
        assert_eq!(initial[1], -1.0);
        let mut widths = initial;
        widths[1] = 260.0;
        widths[2] = 120.0;
        assert!(state.finish(&mut app, &widths));
        let saved = &app.table_columns["process"];
        assert_eq!(saved.widths["pid"], 90.0);
        assert_eq!(saved.widths["name"], 260.0);
        assert_eq!(saved.widths["memory"], 120.0);
        assert_eq!(saved.widths["path"], 380.0);
    }

    #[test]
    fn visible_column_sources_uses_normalized_config() {
        let mut app = App::default();
        app.table_columns.insert(
            "sample".into(),
            TableColumnsConfig {
                order: vec!["c2".into(), "c0".into()],
                hidden: vec!["c1".into()],
                widths: HashMap::new(),
            },
        );
        assert_eq!(visible_column_sources(&app, "sample", 3), vec![2, 0]);
        assert_eq!(
            column_ids_for("process", 22).first().map(String::as_str),
            Some("name")
        );
    }
}
