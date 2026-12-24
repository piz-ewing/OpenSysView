//! 过滤/搜索输入框的历史记录补全弹层。

use cpui::{Align, IconName, Key, Place, Response, Side, Style, Ui};
use std::sync::Arc;

struct CompletionState {
    query: String,
    active: usize,
    dismissed: bool,
    popup_visible: bool,
    popup_rect: Option<(f32, f32, f32, f32)>,
}

impl Default for CompletionState {
    fn default() -> Self {
        Self {
            query: String::new(),
            active: usize::MAX,
            dismissed: false,
            popup_visible: false,
            popup_rect: None,
        }
    }
}

#[derive(Default)]
struct CompletionMatchCache {
    history_mode: bool,
    query: String,
    history_hash: u64,
    matches: Arc<Vec<String>>,
}

fn history_hash(history: &[String]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for entry in history {
        for byte in entry.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 可编辑的下拉输入框（输入框 + 固定向下箭头 + 历史/常用路径弹层）。
pub struct CompletionFieldResult {
    pub submitted: bool,
    pub accepted: bool,
    pub response: Response,
}

pub fn completion_field(
    ui: &mut Ui<'_>,
    key: &str,
    value: &mut String,
    history: &[String],
    open: &mut bool,
    placeholder: &str,
    tooltip: &str,
    mono: bool,
    height: f32,
    small: bool,
) -> CompletionFieldResult {
    let surface = ui.theme().surface;
    let border = ui.theme().border;
    let radius = ui.theme().radius;
    let field = ui
        .container(
            Style::row()
                .w_fill()
                .h(height)
                .pl(6.0)
                .pr(0.0)
                .gap(2.0)
                .items_center()
                .bg(surface)
                .border(1.0, border)
                .rounded(radius)
                .overflow_hidden(),
        )
        .children_with_response(|ui| {
            let mut input = ui
                .text_input(&mut *value)
                .placeholder(placeholder)
                .unframed()
                .w_fill();
            if mono {
                input = input.mono();
            }
            if small {
                input = input.small();
            }
            let input = input.response();
            let submitted = input.submitted();
            let arrow = ui
                .button("")
                .icon(IconName::ChevronUp)
                .small()
                .ghost()
                .icon_only()
                .tooltip(tooltip)
                .response();
            (submitted, arrow, input)
        });
    let (submitted, arrow, input_response) = field.0;
    let field_response = field.1;
    let accepted = history_completion_at(
        ui,
        key,
        &input_response,
        Some(&arrow),
        field_response.rect(),
        value,
        history,
        open,
    );
    CompletionFieldResult {
        submitted,
        accepted,
        response: input_response,
    }
}

/// 当前过滤框的匹配候选弹层是否处于打开状态（仅测试检查用）。
#[cfg(test)]
pub fn completion_visible(ui: &mut Ui<'_>, key: &str) -> bool {
    ui.local_mut(
        ("history-completion", key),
        CompletionState::default,
        |state| state.popup_visible,
    )
}

fn matching_history(history: &[String], query: &str, limit: usize) -> Vec<String> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let mut prefix = Vec::new();
    let mut contained = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in history {
        if entry.eq_ignore_ascii_case(query) {
            continue;
        }
        let lower = entry.to_lowercase();
        if lower.starts_with(&needle) {
            if seen.insert(entry.clone()) {
                prefix.push(entry.clone());
            }
        } else if lower.contains(&needle) && seen.insert(entry.clone()) {
            contained.push(entry.clone());
        }
    }
    prefix.extend(contained);
    prefix.truncate(limit);
    prefix
}

/// 在输入框下方显示统一的历史/补全候选框：
/// 普通输入时只有存在匹配历史才弹匹配项；点击下拉按钮主动切换完整历史；
/// Tab/Enter 接受高亮项，↑/↓ 切换，点击也可选。
/// 返回 `true` 表示本帧已用历史项替换了 `query`。
pub fn history_completion(
    ui: &mut Ui<'_>,
    key: &str,
    input: &Response,
    arrow: Option<&Response>,
    query: &mut String,
    history: &[String],
    history_open: &mut bool,
) -> bool {
    let input_rect = input.rect();
    let field_rect = arrow.map_or(input_rect, |arrow| {
        let arrow_rect = arrow.rect();
        let x = input_rect.x.min(arrow_rect.x);
        let y = input_rect.y.min(arrow_rect.y);
        let right = input_rect.right().max(arrow_rect.right());
        let bottom = input_rect.bottom().max(arrow_rect.bottom());
        cpui::Rect {
            x,
            y,
            w: right - x,
            h: bottom - y,
        }
    });
    history_completion_at(
        ui,
        key,
        input,
        arrow,
        field_rect,
        query,
        history,
        history_open,
    )
}

fn history_completion_at(
    ui: &mut Ui<'_>,
    key: &str,
    input: &Response,
    arrow: Option<&Response>,
    field_rect: cpui::Rect,
    query: &mut String,
    history: &[String],
    history_open: &mut bool,
) -> bool {
    if history.is_empty() {
        *history_open = false;
        return false;
    }

    let (query_changed, old_active, dismissed, popup_visible, popup_rect) = ui.local_mut(
        ("history-completion", key),
        CompletionState::default,
        |state| {
            (
                state.query != *query,
                state.active,
                state.dismissed,
                state.popup_visible,
                state.popup_rect,
            )
        },
    );
    let clear_state = |ui: &mut Ui<'_>, query: &str, dismissed_value: bool| {
        ui.local_mut(
            ("history-completion", key),
            CompletionState::default,
            |state| {
                state.query = query.to_owned();
                state.active = usize::MAX;
                state.dismissed = dismissed_value;
                state.popup_visible = false;
                state.popup_rect = None;
            },
        );
    };

    let pointer = ui.input().pointer;
    let point_in = |x: f32, y: f32, w: f32, h: f32| {
        pointer.is_some_and(|(px, py)| px >= x && px <= x + w && py >= y && py <= y + h)
    };
    let input_rect = input.rect();
    let pointer_in_input = point_in(input_rect.x, input_rect.y, input_rect.w, input_rect.h);
    let pointer_in_arrow = arrow.is_some_and(|arrow| {
        let rect = arrow.rect();
        point_in(rect.x, rect.y, rect.w, rect.h)
    });
    let pointer_in_popup = popup_rect.is_some_and(|(x, y, w, h)| point_in(x, y, w, h));
    let popup_is_open = *history_open || popup_visible || popup_rect.is_some();

    if ui.input().pressed
        && popup_is_open
        && !pointer_in_input
        && !pointer_in_arrow
        && !pointer_in_popup
    {
        *history_open = false;
        clear_state(ui, query, false);
        return false;
    }

    let arrow_clicked = arrow.is_some_and(|arrow| arrow.clicked());
    if arrow_clicked {
        if popup_is_open {
            *history_open = false;
            clear_state(ui, query, true);
            return false;
        }
        *history_open = true;
        ui.focus(input);
        clear_state(ui, query, false);
    } else if !input.focused() && !popup_is_open {
        clear_state(ui, query, false);
        return false;
    }

    let mut history_mode = *history_open;
    if query_changed && !arrow_clicked && history_mode {
        history_mode = false;
        *history_open = false;
    }
    let mut dismissed = dismissed;
    if query_changed || arrow_clicked {
        dismissed = false;
    }
    if !history_mode && dismissed {
        clear_state(ui, query, true);
        return false;
    }

    let history_hash = history_hash(history);
    let matches = ui.local_mut(
        ("completion-matches", key),
        CompletionMatchCache::default,
        |cache| {
            if cache.history_mode != history_mode
                || cache.query != *query
                || cache.history_hash != history_hash
            {
                cache.matches = Arc::new(if history_mode {
                    history.to_vec()
                } else if !query.trim().is_empty() {
                    matching_history(history, query, 8)
                } else {
                    Vec::new()
                });
                cache.history_mode = history_mode;
                cache.query = query.clone();
                cache.history_hash = history_hash;
            }
            Arc::clone(&cache.matches)
        },
    );
    if matches.is_empty() {
        *history_open = false;
        clear_state(ui, query, false);
        return false;
    }

    if popup_is_open && ui.take_key(Key::Escape) {
        *history_open = false;
        clear_state(ui, query, true);
        // cpui 的文本框会先于这里处理 Escape 并清除焦点；弹层关闭后应保持输入框焦点，
        // 这样再按一次 Escape 才能由过滤框把焦点还给列表。
        ui.focus(input);
        return false;
    }

    let mut active = if query_changed || arrow_clicked {
        usize::MAX
    } else {
        old_active
    };
    if active >= matches.len() {
        active = usize::MAX;
    }

    let up = ui.take_key(Key::Up);
    let down = ui.take_key(Key::Down);
    if up {
        active = if active == usize::MAX || active == 0 {
            matches.len() - 1
        } else {
            active - 1
        };
    }
    if down {
        active = if active == usize::MAX || active + 1 >= matches.len() {
            0
        } else {
            active + 1
        };
    }
    let tab = ui.take_key(Key::Tab);
    let submit = input.submitted();
    let chosen = if tab {
        Some(if active < matches.len() { active } else { 0 })
    } else if submit && active < matches.len() {
        Some(active)
    } else {
        None
    };
    if let Some(index) = chosen {
        let item = matches[index].clone();
        *query = item.clone();
        *history_open = false;
        ui.select_text(input, item.len()..item.len());
        clear_state(ui, &item, true);
        ui.request_repaint();
        return true;
    }

    let theme = ui.theme();
    let width = field_rect.w.max(180.0);
    let mut clicked_item: Option<String> = None;
    let (_, popup_response) = ui
        .overlay(Place::Anchored {
            anchor: field_rect,
            side: Side::Top,
            align: Align::End,
        })
        .w(width)
        .p(4.0)
        .gap(2.0)
        .bg_surface()
        .bordered()
        .rounded_md()
        .shadow_md()
        .children_with_response(|ui| {
            for (index, item) in matches.iter().enumerate() {
                let selected = index == active;
                let style = Style::row()
                    .w_fill()
                    .h(24.0)
                    .px(6.0)
                    .items_center()
                    .rounded(3.0)
                    .when(selected, |style| style.bg(theme.accent.alpha(0.15)));
                let clicked = ui
                    .container(style)
                    .hover(|style| style.bg(theme.muted))
                    .children_with_response(|ui| {
                        ui.text(item.as_str()).truncate().text_sm();
                    })
                    .1
                    .clicked();
                if clicked {
                    clicked_item = Some(item.clone());
                    break;
                }
            }
        });
    let popup_rect = popup_response.rect();
    ui.local_mut(
        ("history-completion", key),
        CompletionState::default,
        |state| {
            state.query = query.clone();
            state.active = active;
            state.dismissed = false;
            state.popup_visible = true;
            state.popup_rect = Some((popup_rect.x, popup_rect.y, popup_rect.w, popup_rect.h));
        },
    );

    if let Some(item) = clicked_item {
        *query = item.clone();
        *history_open = false;
        ui.select_text(input, item.len()..item.len());
        clear_state(ui, &item, true);
        ui.request_repaint();
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use cpui::{App, Context, Offscreen, Style, Theme, Ui};
    use std::cell::Cell;
    use std::rc::Rc;

    struct Probe {
        query: String,
        history: Vec<String>,
        open: bool,
        arrow: Rc<Cell<(f32, f32, f32, f32)>>,
        visible: Rc<Cell<bool>>,
    }

    impl App for Probe {
        fn ui(&mut self, ui: &mut Ui<'_>) {
            let history = self.history.clone();
            let arrow_rect = Rc::clone(&self.arrow);
            let visible = Rc::clone(&self.visible);
            let mut open = self.open;
            ui.column().w(400.0).h_fill().p(10.0).children(|ui| {
                ui.container(
                    Style::row()
                        .w(320.0)
                        .h(24.0)
                        .px(6.0)
                        .gap(2.0)
                        .items_center(),
                )
                .children_with_response(|ui| {
                    let input = ui.text_input(&mut self.query).w_fill().response();
                    let arrow = ui.button("v").small().response();
                    let rect = arrow.rect();
                    arrow_rect.set((rect.x, rect.y, rect.w, rect.h));
                    visible.set(completion_visible(ui, "probe"));
                    let _ = history_completion(
                        ui,
                        "probe",
                        &input,
                        Some(&arrow),
                        &mut self.query,
                        &history,
                        &mut open,
                    );
                });
            });
            self.open = open;
        }
    }

    fn click_at(ctx: &mut Context, target: &mut Offscreen, app: &mut Probe, pos: (f32, f32)) {
        ctx.input.pointer = Some(pos);
        ctx.frame(target, app);
        ctx.input.pressed = true;
        ctx.input.down = true;
        ctx.frame(target, app);
        ctx.input.pressed = false;
        ctx.input.down = false;
        ctx.input.released = true;
        ctx.frame(target, app);
        ctx.input.released = false;
        ctx.input.pointer = Some((pos.0 + 1.0, pos.1));
        ctx.frame(target, app);
    }

    fn click_arrow(ctx: &mut Context, target: &mut Offscreen, app: &mut Probe) {
        let (x, y, w, h) = app.arrow.get();
        click_at(ctx, target, app, (x + w / 2.0, y + h / 2.0));
    }

    #[test]
    fn completion_arrow_toggles_item_selects_and_outside_dismisses() {
        let Ok(mut target) = Offscreen::new(500.0, 400.0, 1.0) else {
            return;
        };
        let mut ctx = Context::new(Theme::light());
        let mut app = Probe {
            query: String::new(),
            history: vec!["C:\\A".into(), "C:\\B".into()],
            open: false,
            arrow: Rc::new(Cell::new((0.0, 0.0, 0.0, 0.0))),
            visible: Rc::new(Cell::new(false)),
        };
        ctx.frame(&mut target, &mut app);
        click_arrow(&mut ctx, &mut target, &mut app);
        assert!(app.open && app.visible.get(), "arrow opens the list");
        click_arrow(&mut ctx, &mut target, &mut app);
        assert!(!app.open && !app.visible.get(), "arrow closes the list");

        click_arrow(&mut ctx, &mut target, &mut app);
        assert!(app.open);
        click_at(&mut ctx, &mut target, &mut app, (50.0, 52.0));
        assert_eq!(app.query, "C:\\A");
        assert!(!app.open, "choosing an item closes the list");
        assert!(!app.visible.get());

        click_arrow(&mut ctx, &mut target, &mut app);
        assert!(app.open);
        click_at(&mut ctx, &mut target, &mut app, (350.0, 220.0));
        assert!(!app.open, "clicking outside closes the list");
        assert!(!app.visible.get());
    }
}
