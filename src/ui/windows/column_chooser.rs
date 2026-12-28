use super::*;
use crate::domain::table_columns::TableColumnsConfig;
use cpui::{CursorIcon, Place};

#[derive(Clone, Debug)]
pub(crate) struct ColumnChoice {
    pub(crate) id: String,
    pub(crate) label: String,
}

#[derive(Clone, Debug)]
struct ActiveDrag {
    id: String,
    start_y: f32,
    moved: bool,
    target: Option<usize>,
}

const ACTIVE_DRAG_THRESHOLD: f32 = 4.0;
const ACTIVE_ROW_HEIGHT: f32 = 23.0;
const ACTIVE_LIST_HEIGHT: f32 = 232.0;
const ACTIVE_DRAG_SCROLL_MARGIN: f32 = 20.0;
const ACTIVE_DRAG_SCROLL_STEP: f32 = 14.0;

fn drag_insertion(
    pointer_y: f32,
    list_rect: Rect,
    scroll: f32,
    row_height: f32,
    visible_len: usize,
) -> usize {
    let row = ((pointer_y - list_rect.y + scroll) / row_height).floor();
    if row < 0.0 {
        0
    } else if row >= visible_len as f32 {
        visible_len
    } else {
        let index = row as usize;
        let row_top = list_rect.y + index as f32 * row_height - scroll;
        if pointer_y < row_top + row_height * 0.5 {
            index
        } else {
            index + 1
        }
    }
}

pub(crate) struct ChooseColumnsState {
    pub(crate) layout_key: String,
    pub(crate) columns: Vec<ColumnChoice>,
    pub(crate) config: TableColumnsConfig,
    inactive_search: String,
    active_search: String,
    selected_inactive: Option<String>,
    selected_active: Option<String>,
    drag: Option<ActiveDrag>,
}

fn keeps_double_click_toggling(clicks: u32) -> bool {
    clicks >= 2 && clicks % 2 == 0
}

fn next_visible_after_removal(visible: &[String], removed: &str) -> Option<String> {
    let position = visible.iter().position(|row| row == removed)?;
    visible
        .get(position + 1)
        .or_else(|| position.checked_sub(1).and_then(|index| visible.get(index)))
        .cloned()
}

impl ChooseColumnsState {
    pub(crate) fn new(
        layout_key: &str,
        columns: Vec<ColumnChoice>,
        config: TableColumnsConfig,
    ) -> Self {
        Self {
            layout_key: layout_key.to_owned(),
            columns,
            config,
            inactive_search: String::new(),
            active_search: String::new(),
            selected_inactive: None,
            selected_active: None,
            drag: None,
        }
    }

    fn reset_defaults(&mut self) {
        self.config = TableColumnsConfig::for_columns(&self.ids());
        self.inactive_search.clear();
        self.active_search.clear();
        self.selected_inactive = None;
        self.selected_active = None;
        self.drag = None;
    }

    fn apply_drag_reorder(&mut self, visible_rows: &[String], drag_id: &str, insertion: usize) {
        if visible_rows.len() <= 1 {
            return;
        }
        let insertion = insertion.min(visible_rows.len());
        let mut remaining: Vec<String> = self
            .config
            .order
            .iter()
            .filter(|id| **id != drag_id)
            .cloned()
            .collect();
        let insert_at = if insertion == 0 {
            visible_rows
                .iter()
                .find(|id| **id != drag_id)
                .and_then(|anchor| remaining.iter().position(|id| id == anchor))
        } else if insertion >= visible_rows.len() {
            visible_rows
                .iter()
                .rev()
                .find(|id| **id != drag_id)
                .and_then(|anchor| {
                    remaining
                        .iter()
                        .position(|id| id == anchor)
                        .map(|index| index + 1)
                })
        } else {
            visible_rows[insertion..]
                .iter()
                .find(|id| **id != drag_id)
                .and_then(|anchor| remaining.iter().position(|id| id == anchor))
                .or_else(|| {
                    visible_rows[..insertion]
                        .iter()
                        .rev()
                        .find(|id| **id != drag_id)
                        .and_then(|anchor| {
                            remaining
                                .iter()
                                .position(|id| id == anchor)
                                .map(|index| index + 1)
                        })
                })
        };
        let Some(index) = insert_at else {
            return;
        };
        remaining.insert(index, drag_id.to_owned());
        if remaining != self.config.order {
            self.config.order = remaining;
        }
    }

    fn ids(&self) -> Vec<String> {
        self.columns
            .iter()
            .map(|column| column.id.clone())
            .collect()
    }

    fn label(&self, id: &str) -> String {
        self.columns
            .iter()
            .find(|column| column.id == id)
            .map(|column| column.label.clone())
            .unwrap_or_else(|| id.to_owned())
    }

    fn matching(&self, ids: &[String], search: &str) -> Vec<String> {
        let needle = search.trim().to_lowercase();
        if needle.is_empty() {
            return ids.to_vec();
        }
        ids.iter()
            .filter(|id| self.label(id).to_lowercase().contains(&needle))
            .cloned()
            .collect()
    }

    fn inactive_rows(&self) -> Vec<(String, String)> {
        self.matching(&self.config.hidden, &self.inactive_search)
            .into_iter()
            .map(|id| {
                let label = self.label(&id);
                (id, label)
            })
            .collect()
    }

    fn active_rows(&self) -> Vec<(String, String)> {
        self.matching(&self.config.order, &self.active_search)
            .into_iter()
            .map(|id| {
                let label = self.label(&id);
                (id, label)
            })
            .collect()
    }

    fn show_selected(&mut self, id: &str) -> bool {
        let visible: Vec<String> = self
            .inactive_rows()
            .into_iter()
            .map(|(row, _)| row)
            .collect();
        let next = next_visible_after_removal(&visible, id);
        if !self.config.show(id) {
            return false;
        }
        self.selected_active = None;
        self.selected_inactive = next;
        true
    }

    fn hide_selected(&mut self, id: &str) -> bool {
        let visible: Vec<String> = self.active_rows().into_iter().map(|(row, _)| row).collect();
        let next = next_visible_after_removal(&visible, id);
        if !self.config.hide(&self.ids(), id) {
            return false;
        }
        self.selected_inactive = None;
        self.selected_active = next;
        true
    }

    fn move_selected(&mut self, id: &str, offset: isize) -> bool {
        self.config.move_by(id, offset)
    }

    pub(crate) fn commit(&self) -> TableColumnsConfig {
        let mut config = self.config.clone();
        config.normalize(&self.ids());
        config
    }
}

impl App {
    pub(crate) fn choose_columns_dialog(
        &mut self,
        ui: &mut Ui<'_>,
        state: &mut ChooseColumnsState,
    ) -> bool {
        let mut close = false;
        let inactive_rows = state.inactive_rows();
        let active_rows = state.active_rows();
        let inactive_selected = state
            .selected_inactive
            .as_deref()
            .filter(|id| inactive_rows.iter().any(|(row, _)| row == id))
            .map(str::to_owned);
        let active_selected = state
            .selected_active
            .as_deref()
            .filter(|id| active_rows.iter().any(|(row, _)| row == id))
            .map(str::to_owned);
        let active_index = active_selected
            .as_deref()
            .and_then(|id| state.config.order.iter().position(|item| item == id));
        let can_hide = active_selected.is_some() && state.config.order.len() > 1;
        let can_move_up = active_index.is_some_and(|index| index > 0);
        let can_move_down = active_index.is_some_and(|index| index + 1 < state.config.order.len());
        let mut new_inactive = None;
        let mut new_active = None;
        let mut show_double = None;
        let mut hide_double = None;
        let mut show_clicked = false;
        let mut hide_clicked = false;
        let mut move_up_clicked = false;
        let mut move_down_clicked = false;
        let mut confirm = false;
        let mut reset_defaults = false;
        let dragging_id = state
            .drag
            .as_ref()
            .filter(|drag| drag.moved)
            .map(|drag| drag.id.clone());
        let drag_moved_before = dragging_id.is_some();
        let mut pressed_active = None;
        let mut active_list_response = None;
        let theme = ui.theme();
        let (selected_bg, _) = crate::ui::theme::table_selection_colors(theme);
        ui.column().w_fill().gap(10).children(|ui| {
            ui.text(t!("choose_columns_prompt")).text_sm();
            ui.row().w_fill().gap(6).items_start().children(|ui| {
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(t!("inactive_columns")).text_sm();
                    ui.text_input(&mut state.inactive_search)
                        .placeholder(t!("inactive_columns").to_string())
                        .small()
                        .w_fill();
                    ui.container(
                        Style::column()
                            .w_fill()
                            .h(ACTIVE_LIST_HEIGHT)
                            .p(2.0)
                            .border(1.0, theme.border)
                            .rounded(theme.radius_sm),
                    )
                    .children(|ui| {
                        ui.list(inactive_rows.len())
                            .row_height(ACTIVE_ROW_HEIGHT)
                            .h_fill()
                            .show(|ui, row| {
                                let Some((id, label)) = inactive_rows.get(row) else {
                                    return;
                                };
                                let selected = inactive_selected.as_deref() == Some(id.as_str());
                                let response = column_list_row(
                                    ui,
                                    label,
                                    selected,
                                    false,
                                    selected_bg,
                                    crate::ui::theme::table_hover_overlay(theme),
                                );
                                if keeps_double_click_toggling(response.clicks()) {
                                    show_double = Some(id.clone());
                                } else if response.clicked() {
                                    new_inactive = Some(id.clone());
                                }
                            });
                    });
                });
                ui.column().w(80).gap(8).pt(24).children(|ui| {
                    if ui
                        .button(t!("show_column"))
                        .small()
                        .w_fill()
                        .disabled(inactive_selected.is_none())
                        .clicked()
                    {
                        show_clicked = true;
                    }
                    if ui
                        .button(t!("hide_column"))
                        .small()
                        .w_fill()
                        .disabled(!can_hide)
                        .clicked()
                    {
                        hide_clicked = true;
                    }
                });
                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text(t!("active_columns")).text_sm();
                    ui.text_input(&mut state.active_search)
                        .placeholder(t!("active_columns").to_string())
                        .small()
                        .w_fill();
                    ui.container(
                        Style::column()
                            .w_fill()
                            .h(ACTIVE_LIST_HEIGHT)
                            .p(2.0)
                            .border(1.0, theme.border)
                            .rounded(theme.radius_sm),
                    )
                    .children(|ui| {
                        let response = ui
                            .list(active_rows.len())
                            .row_height(ACTIVE_ROW_HEIGHT)
                            .h_fill()
                            .show(|ui, row| {
                                let Some((id, label)) = active_rows.get(row) else {
                                    return;
                                };
                                let selected = active_selected.as_deref() == Some(id.as_str())
                                    || dragging_id.as_deref() == Some(id.as_str());
                                let response = column_list_row(
                                    ui,
                                    label,
                                    selected,
                                    true,
                                    selected_bg,
                                    crate::ui::theme::table_hover_overlay(theme),
                                );
                                if response.pressed() && pressed_active.is_none() {
                                    pressed_active = Some(id.clone());
                                }
                                if !drag_moved_before {
                                    if keeps_double_click_toggling(response.clicks()) {
                                        hide_double = Some(id.clone());
                                    } else if response.clicked() {
                                        new_active = Some(id.clone());
                                    }
                                }
                            });
                        active_list_response = Some(response);
                    });
                });
                ui.column().w(80).gap(8).pt(24).children(|ui| {
                    if ui
                        .button(t!("move_up"))
                        .small()
                        .w_fill()
                        .disabled(!can_move_up)
                        .clicked()
                    {
                        move_up_clicked = true;
                    }
                    if ui
                        .button(t!("move_down"))
                        .small()
                        .w_fill()
                        .disabled(!can_move_down)
                        .clicked()
                    {
                        move_down_clicked = true;
                    }
                });
            });
            ui.row().w_fill().items_center().gap(8).children(|ui| {
                if ui.button(t!("restore_default_columns")).small().clicked() {
                    reset_defaults = true;
                }
                ui.spacer();
                if ui
                    .button(t!("ok"))
                    .primary()
                    .disabled(state.config.order.is_empty())
                    .clicked()
                {
                    confirm = true;
                }
                if ui.button(t!("cancel")).clicked() {
                    close = true;
                }
            });
        });
        if reset_defaults {
            state.reset_defaults();
        }
        let pointer_y = ui.input().pointer.map(|(_, y)| y);
        if state.drag.is_none()
            && let Some(id) = pressed_active
            && active_rows.len() > 1
        {
            state.drag = Some(ActiveDrag {
                id,
                start_y: pointer_y.unwrap_or(0.0),
                moved: false,
                target: None,
            });
        }
        if state.drag.as_ref().is_some_and(|drag| drag.moved) && ui.take_key(Key::Escape) {
            state.drag = None;
            return close;
        }
        if let Some(drag) = state.drag.as_mut()
            && let Some(pointer_y) = pointer_y
            && (pointer_y - drag.start_y).abs() >= ACTIVE_DRAG_THRESHOLD
        {
            drag.moved = true;
        }
        let active_row_height = crate::ui::controls::table::table_row_height(ui, ACTIVE_ROW_HEIGHT);
        let drag_moved = state.drag.as_ref().is_some_and(|drag| drag.moved);
        if drag_moved
            && ui.input().down
            && let (Some(pointer_y), Some(list_response)) = (pointer_y, active_list_response)
        {
            let rect = list_response.rect();
            let scroll = ui.scroll_offset(&list_response);
            let insertion = drag_insertion(
                pointer_y,
                rect,
                scroll,
                active_row_height,
                active_rows.len(),
            );
            if let Some(drag) = state.drag.as_mut() {
                drag.target = Some(insertion);
            }
            let offset = ui.scroll_offset(&list_response);
            let metrics = ui.scroll_metrics(&list_response);
            let next_offset = if pointer_y < rect.y + ACTIVE_DRAG_SCROLL_MARGIN {
                (offset - ACTIVE_DRAG_SCROLL_STEP).max(0.0)
            } else if pointer_y > rect.y + rect.h - ACTIVE_DRAG_SCROLL_MARGIN {
                (offset + ACTIVE_DRAG_SCROLL_STEP)
                    .min(metrics.map_or(offset, |metrics| metrics.max_offset()))
            } else {
                offset
            };
            if (next_offset - offset).abs() > 0.01 {
                ui.set_scroll_offset(&list_response, next_offset);
                ui.request_repaint();
            }
        }
        if !ui.input().down {
            let finished = state.drag.take();
            if let Some(drag) = finished
                && drag.moved
                && let Some(insertion) = drag.target
            {
                let visible_ids: Vec<String> =
                    active_rows.iter().map(|(id, _)| id.clone()).collect();
                state.apply_drag_reorder(&visible_ids, &drag.id, insertion);
            }
        }
        if let Some(drag) = state.drag.as_ref().filter(|drag| drag.moved)
            && let (Some((pointer_x, pointer_y)), Some(list_response)) =
                (ui.input().pointer, active_list_response)
        {
            let rect = list_response.rect();
            let scroll = ui.scroll_offset(&list_response);
            let insertion = drag.target.unwrap_or(0).min(active_rows.len());
            let line_y = (rect.y + insertion as f32 * active_row_height - scroll)
                .clamp(rect.y + 1.0, rect.y + rect.h - 1.0);
            ui.overlay(Place::At(rect.x + 3.0, line_y - 1.0))
                .style(
                    Style::row()
                        .w((rect.w - 6.0).max(1.0))
                        .h(2.0)
                        .bg(theme.accent)
                        .rounded(1.0),
                )
                .children(|_| {});
            let (window_width, window_height) = ui.window_size();
            let label = state.label(&drag.id);
            let ghost_width = (rect.w - 8.0).max(80.0);
            let ghost_x = (pointer_x + 12.0)
                .min((window_width - ghost_width - 4.0).max(0.0))
                .max(0.0);
            let ghost_y = (pointer_y - active_row_height * 0.5)
                .clamp(4.0, (window_height - active_row_height - 4.0).max(4.0));
            let ghost_style = Style::row()
                .w(ghost_width)
                .h(active_row_height)
                .px(8.0)
                .gap(6.0)
                .items_center()
                .bg(theme.muted)
                .border(1.0, theme.accent.alpha(0.45))
                .rounded(theme.radius_sm);
            ui.overlay(Place::At(ghost_x, ghost_y))
                .style(ghost_style)
                .shadow_sm()
                .children(|ui| {
                    ui.icon(IconName::GripVertical)
                        .size(12.0)
                        .text_color(theme.accent);
                    ui.text(label).truncate().w_fill();
                });
            ui.set_cursor(CursorIcon::Grabbing);
            ui.request_repaint();
        }
        if let Some(id) = new_inactive {
            state.selected_inactive = Some(id);
            state.selected_active = None;
        }
        if let Some(id) = new_active {
            state.selected_active = Some(id);
            state.selected_inactive = None;
        }
        if show_clicked {
            if let Some(id) = state.selected_inactive.clone() {
                state.show_selected(&id);
            }
        }
        if hide_clicked {
            if let Some(id) = state.selected_active.clone() {
                state.hide_selected(&id);
            }
        }
        if let Some(id) = show_double {
            state.show_selected(&id);
        }
        if let Some(id) = hide_double
            && !state.hide_selected(&id)
        {
            state.selected_active = Some(id);
            state.selected_inactive = None;
        }
        if move_up_clicked {
            if let Some(id) = state.selected_active.clone() {
                state.move_selected(&id, -1);
            }
        }
        if move_down_clicked {
            if let Some(id) = state.selected_active.clone() {
                state.move_selected(&id, 1);
            }
        }
        if confirm && !state.config.order.is_empty() {
            let config = state.commit();
            self.apply_table_columns_config(&state.layout_key, &state.columns, config);
            close = true;
        }
        close
    }
}

fn column_list_row(
    ui: &mut Ui<'_>,
    label: &str,
    selected: bool,
    draggable: bool,
    selected_bg: Color,
    hover_bg: Color,
) -> Response {
    let theme = ui.theme();
    let (_, selected_fg) = crate::ui::theme::table_selection_colors(theme);
    let mut style = Style::row()
        .w_fill()
        .h(ACTIVE_ROW_HEIGHT)
        .px(6.0)
        .gap(4.0)
        .items_center()
        .rounded(3.0)
        .overflow_hidden();
    if selected {
        style = style.bg(selected_bg);
    }
    let (_, response) = ui
        .container(style)
        .hover(|style| style.bg(hover_bg))
        .children_with_response(|ui| {
            if draggable {
                let color = if selected {
                    selected_fg
                } else {
                    theme.muted_foreground
                };
                ui.icon(IconName::GripVertical).size(12.0).text_color(color);
            } else {
                ui.container(Style::row().w(12.0).h(12.0));
            }
            let color = if selected {
                selected_fg
            } else {
                theme.foreground
            };
            ui.text(label).truncate().w_fill().text_color(color);
        });
    if draggable && response.hovered() {
        ui.set_cursor(CursorIcon::Grab);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> ChooseColumnsState {
        let choices = ["a", "b", "c"]
            .into_iter()
            .map(|id| ColumnChoice {
                id: id.to_owned(),
                label: format!("Column {id}"),
            })
            .collect();
        ChooseColumnsState::new(
            "test",
            choices,
            TableColumnsConfig {
                order: vec!["a".into(), "b".into()],
                hidden: vec!["c".into()],
                widths: HashMap::new(),
            },
        )
    }

    #[test]
    fn show_hide_and_move_edit_only_the_draft_config() {
        let mut state = state();
        assert!(state.show_selected("c"));
        assert_eq!(state.config.order, vec!["a", "b", "c"]);
        assert!(state.config.hidden.is_empty());
        assert!(state.move_selected("c", -1));
        assert_eq!(state.config.order, vec!["a", "c", "b"]);
        assert!(!state.move_selected("a", -1));
        assert!(state.hide_selected("b"));
        assert_eq!(state.config.order, vec!["a", "c"]);
        assert_eq!(state.config.hidden, vec!["b"]);
        assert!(state.hide_selected("a"));
        assert!(!state.hide_selected("c"));
        assert_eq!(state.commit().order, vec!["c"]);
    }

    #[test]
    fn repeated_double_clicks_toggle_on_every_second_click() {
        for clicks in [0, 1, 3, 5, 7] {
            assert!(!keeps_double_click_toggling(clicks), "clicks={clicks}");
        }
        for clicks in [2, 4, 6, 8] {
            assert!(keeps_double_click_toggling(clicks), "clicks={clicks}");
        }
    }

    #[test]
    fn show_and_hide_select_the_next_row_in_the_same_list() {
        let columns = ["a", "b", "c", "d"]
            .into_iter()
            .map(|id| ColumnChoice {
                id: id.to_owned(),
                label: format!("Column {id}"),
            })
            .collect();
        let mut state = ChooseColumnsState::new(
            "test",
            columns,
            TableColumnsConfig {
                order: vec!["a".into(), "b".into()],
                hidden: vec!["c".into(), "d".into()],
                widths: HashMap::new(),
            },
        );
        assert!(state.show_selected("c"));
        assert_eq!(state.selected_inactive.as_deref(), Some("d"));
        assert_eq!(state.selected_active, None);
        assert!(state.show_selected("d"));
        assert_eq!(state.selected_inactive, None);
        assert_eq!(state.selected_active, None);

        assert!(state.hide_selected("b"));
        assert_eq!(state.selected_active.as_deref(), Some("c"));
        assert_eq!(state.selected_inactive, None);
        assert!(state.hide_selected("c"));
        assert_eq!(state.selected_active.as_deref(), Some("d"));
        assert!(state.hide_selected("a"));
        assert_eq!(state.selected_active.as_deref(), Some("d"));
        assert!(!state.hide_selected("d"));
        assert_eq!(state.selected_active.as_deref(), Some("d"));
    }

    #[test]
    fn hiding_the_last_row_selects_the_previous_row_and_search_limits_next() {
        let mut state = state();
        assert!(state.hide_selected("b"));
        assert_eq!(state.selected_active.as_deref(), Some("a"));
        assert_eq!(state.selected_inactive, None);

        let columns = ["a", "b", "c", "d"]
            .into_iter()
            .map(|id| ColumnChoice {
                id: id.to_owned(),
                label: format!("Column {id}"),
            })
            .collect();
        let mut filtered = ChooseColumnsState::new(
            "test",
            columns,
            TableColumnsConfig {
                order: vec!["a".into(), "b".into()],
                hidden: vec!["c".into(), "d".into()],
                widths: HashMap::new(),
            },
        );
        filtered.inactive_search = "Column c".into();
        assert!(filtered.show_selected("c"));
        assert_eq!(filtered.selected_inactive, None);
        assert!(filtered.config.hidden.contains(&"d".to_string()));
    }

    #[test]
    fn search_filters_by_display_label_without_reordering() {
        let mut state = state();
        state.active_search = "Column b".into();
        assert_eq!(
            state
                .active_rows()
                .into_iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec!["b"]
        );
        assert_eq!(state.inactive_rows().len(), 1);
    }

    #[test]
    fn drag_reorders_only_active_columns() {
        let mut state = state();
        state.config.order = vec!["a".into(), "b".into(), "c".into()];
        state.config.hidden.clear();
        state.drag = Some(ActiveDrag {
            id: "a".into(),
            start_y: 8.0,
            moved: true,
            target: Some(3),
        });
        let rows: Vec<String> = ["a", "b", "c"].into_iter().map(str::to_owned).collect();
        let insertion = drag_insertion(66.0, Rect::new(0.0, 0.0, 180.0, 232.0), 0.0, 23.0, 3);
        assert_eq!(insertion, 3);
        state.apply_drag_reorder(&rows, "a", insertion);
        assert_eq!(state.config.order, vec!["b", "c", "a"]);
    }

    #[test]
    fn reset_defaults_restores_visibility_order_and_widths() {
        let mut state = state();
        state.config.order = vec!["b".into()];
        state.config.hidden = vec!["a".into(), "c".into()];
        state.config.widths.insert("b".into(), 120.0);
        state.active_search = "b".into();
        state.inactive_search = "a".into();
        state.reset_defaults();
        assert_eq!(state.config.order, vec!["a", "b", "c"]);
        assert!(state.config.hidden.is_empty());
        assert!(state.config.widths.is_empty());
        assert!(state.active_search.is_empty());
        assert!(state.inactive_search.is_empty());
    }
}
