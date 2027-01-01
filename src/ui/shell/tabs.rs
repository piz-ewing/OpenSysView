use crate::messages::tr;
use cpui::{FontWeight, Style, Ui};

use crate::app::{App, MAIN_TABS};
use crate::ui::theme;

pub fn page_tabs(ui: &mut Ui<'_>, current: &mut usize, labels: &[String]) {
    let tabs: Vec<(usize, String)> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| (i, tr(label).into_owned()))
        .collect();
    if !tabs.is_empty() {
        if theme::page_tab_colors().is_some() {
            page_tabs_muted(ui, current, labels, &[]);
        } else {
            ui.tabs(current, &tabs).line();
        }
    }
}

/// 文件扫描等页面的横向标签：无数据的标签文字使用灰色，但仍可点击查看空页。
pub fn page_tabs_muted(ui: &mut Ui<'_>, current: &mut usize, labels: &[String], muted: &[bool]) {
    let tabs: Vec<(usize, String)> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| (i, tr(label).into_owned()))
        .collect();
    if tabs.is_empty() {
        return;
    }
    let t = ui.theme();
    let palette = theme::page_tab_colors();
    let active_color = palette.map_or(t.foreground, |p| p.active);
    let active_mark = palette.map_or(t.foreground, |p| p.underline);
    let inactive_color = palette.map_or(t.muted_foreground, |p| p.inactive);
    let muted_color = palette.map_or(theme::spec().sidebar.muted_text, |p| p.muted);
    ui.row()
        .w_fill()
        .h(t.control_height)
        .gap(4.0)
        .items_stretch()
        .children(|ui| {
            for (i, label) in tabs {
                let selected = *current == i;
                let is_muted = muted.get(i).copied().unwrap_or(false);
                let color = if selected {
                    active_color
                } else if is_muted {
                    muted_color
                } else {
                    inactive_color
                };
                let clicked = ui
                    .container(
                        Style::column()
                            .h_fill()
                            .px(t.spacing * 1.5)
                            .pt(2.0)
                            .items_center(),
                    )
                    .children_with_response(|ui| {
                        ui.container(Style::row().h_fill().items_center())
                            .children(|ui| {
                                if selected && palette.is_some() {
                                    ui.text(label)
                                        .text_size(t.font_size)
                                        .text_color(color)
                                        .font_weight(FontWeight::MEDIUM)
                                        .truncate();
                                } else {
                                    ui.text(label)
                                        .text_size(t.font_size)
                                        .text_color(color)
                                        .truncate();
                                }
                            });
                        let mark = if selected {
                            active_mark
                        } else {
                            active_mark.alpha(0.0)
                        };
                        ui.container(Style::row().w_fill().h(2.0).rounded(1.0).bg(mark))
                            .children(|_| {});
                    })
                    .1
                    .clicked();
                if clicked {
                    *current = i;
                }
            }
        });
}

pub fn nav_sidebar(ui: &mut Ui<'_>, current: &mut usize, labels: &[String]) {
    nav_sidebar_muted(ui, current, labels, &[]);
}

pub fn nav_sidebar_muted(ui: &mut Ui<'_>, current: &mut usize, labels: &[String], muted: &[bool]) {
    if labels.is_empty() {
        return;
    }
    let spec = theme::spec().sidebar;
    if spec.boxed {
        nav_sidebar_boxed(ui, current, labels, muted);
        return;
    }
    ui.column()
        .w(spec.width)
        .h_fill()
        .gap(spec.gap)
        .px(spec.pad_x)
        .py(spec.pad_y)
        .bg(spec.bg)
        .backdrop_blur(theme::chrome_blur())
        .children(|ui| {
            for (i, label) in labels.iter().enumerate() {
                let label = tr(label);
                let is_muted = muted.get(i).copied().unwrap_or(false);
                let selected = *current == i;
                let mut style = Style::row()
                    .w_fill()
                    .h(spec.item_height)
                    .px(spec.item_px)
                    .items_center()
                    .rounded(spec.item_radius);
                if selected {
                    style = style.bg(spec.active_bg);
                    if let Some(border) = theme::sidebar_active_border() {
                        style = style.border(1.0, border);
                    }
                }
                let clicked = ui
                    .container(style)
                    .hover(move |s| if selected { s } else { s.bg(spec.hover_bg) })
                    .children_with_response(|ui| {
                        let text = ui.text(label.as_ref()).text_size(spec.font_size).truncate();
                        if selected {
                            text.text_color(spec.active_fg)
                                .font_weight(spec.active_weight);
                            theme::paint_button_decor(ui, spec.item_height);
                        } else if is_muted {
                            text.text_color(spec.muted_text);
                        } else {
                            text.text_color(spec.text);
                        }
                    })
                    .1
                    .clicked();
                if clicked {
                    *current = i;
                }
            }
        });
    if spec.divider {
        ui.vertical_separator();
    }
}

fn nav_sidebar_boxed(ui: &mut Ui<'_>, current: &mut usize, labels: &[String], muted: &[bool]) {
    let spec = theme::spec().sidebar;
    ui.column()
        .w(spec.width)
        .h_fill()
        .bg(spec.outer_bg)
        .backdrop_blur(theme::chrome_blur())
        .children(|ui| {
            ui.column()
                .w_fill()
                .gap(0.0)
                .bg(spec.bg)
                .border(1.0, spec.box_border)
                .children(|ui| {
                    for (i, label) in labels.iter().enumerate() {
                        if i > 0 {
                            ui.container(Style::row().w_fill().h(1.0).bg(spec.box_border))
                                .children(|_| {});
                        }
                        let label = tr(label);
                        let is_muted = muted.get(i).copied().unwrap_or(false);
                        let selected = *current == i;
                        let bg = if selected { spec.active_bg } else { spec.bg };
                        let clicked = ui
                            .container(
                                Style::row()
                                    .w_fill()
                                    .h(spec.item_height)
                                    .px(spec.item_px)
                                    .items_center()
                                    .justify_center()
                                    .bg(bg),
                            )
                            .hover(move |s| if selected { s } else { s.bg(spec.hover_bg) })
                            .children_with_response(|ui| {
                                let text =
                                    ui.text(label.as_ref()).text_size(spec.font_size).truncate();
                                if selected {
                                    text.text_color(spec.active_fg)
                                        .font_weight(spec.active_weight);
                                } else if is_muted {
                                    text.text_color(spec.muted_text);
                                } else {
                                    text.text_color(spec.text);
                                }
                            })
                            .1
                            .clicked();
                        if clicked {
                            *current = i;
                        }
                    }
                });
        });
}

/// 经典 Windows 属性页 / 淡框回归风格标签。
/// [OpenSysView cpui extension] cpui 内置 `ui.tabs` 只提供 card / line 两种样式，
/// 这里用标准 container 组合实现主题化标签外观。
pub fn classic_tabs(ui: &mut Ui<'_>, current: &mut usize, tabs: &[(usize, String)]) {
    classic_tabs_inner(ui, current, tabs, false);
}

/// 主窗口主标签栏：在标签行内附带右上角的灯笼装饰。
pub fn main_tabs(ui: &mut Ui<'_>, current: &mut usize, tabs: &[(usize, String)]) {
    classic_tabs_inner(ui, current, tabs, true);
}

fn classic_tabs_inner(
    ui: &mut Ui<'_>,
    current: &mut usize,
    tabs: &[(usize, String)],
    lantern: bool,
) {
    if tabs.is_empty() {
        return;
    }
    let spec = theme::spec().tabs;
    ui.row()
        .w_fill()
        .h(spec.bar_height)
        .items_end()
        .gap(spec.gap)
        .px(spec.bar_pad_x)
        .bg(spec.bar_bg)
        .backdrop_blur(theme::chrome_blur())
        .children(|ui| {
            if let Some((top, bottom)) = theme::tabs_bar_lines() {
                ui.container(
                    Style::row()
                        .absolute()
                        .left(-spec.bar_pad_x)
                        .right(-spec.bar_pad_x)
                        .top(0.0)
                        .h(1.0)
                        .bg(top),
                )
                .children(|_| {});
                ui.container(
                    Style::row()
                        .absolute()
                        .left(-spec.bar_pad_x)
                        .right(-spec.bar_pad_x)
                        .bottom(0.0)
                        .h(1.0)
                        .bg(bottom),
                )
                .children(|_| {});
            }
            for (value, label) in tabs {
                let selected = *current == *value;
                let bg = if selected {
                    spec.active_bg
                } else {
                    spec.idle_bg
                };
                let border = if selected {
                    spec.active_border
                } else {
                    spec.idle_border
                };
                let mut style = Style::row()
                    .h(if selected {
                        spec.active_height
                    } else {
                        spec.idle_height
                    })
                    .px(if selected {
                        spec.pad_x_active
                    } else {
                        spec.pad_x_idle
                    })
                    .items_center()
                    .rounded_tl(spec.radius)
                    .rounded_tr(spec.radius)
                    .border(1.0, border);
                if selected {
                    if let Some(gradient) = theme::tabs_active_gradient() {
                        style = style.bg_gradient(gradient);
                    } else {
                        style = style.bg(bg);
                    }
                } else {
                    style = style.bg(bg);
                }
                if selected && spec.shadow_alpha > 0.0 {
                    style = style.shadow(6.0, 1.0, spec.active_text.alpha(spec.shadow_alpha));
                }
                let clicked = ui
                    .container(style)
                    .hover(move |s| {
                        if selected {
                            s
                        } else {
                            s.bg(spec.hover_bg).border(1.0, spec.hover_border)
                        }
                    })
                    .children_with_response(|ui| {
                        let text = ui
                            .text(label.clone())
                            .text_size(spec.font_size)
                            .text_color(if selected {
                                spec.active_text
                            } else {
                                spec.idle_text
                            })
                            .truncate();
                        if selected {
                            text.font_weight(spec.active_weight);
                        } else {
                            drop(text);
                        }
                        theme::paint_tab_decor(ui, selected);
                    })
                    .1
                    .clicked();
                if clicked {
                    *current = *value;
                }
            }
            if lantern {
                theme::paint_main_tabs_lantern(ui);
            }
        });
}

impl App {
    pub fn render_main_tabs(&mut self, ui: &mut Ui<'_>) {
        let tabs: Vec<(usize, String)> = MAIN_TABS
            .iter()
            .map(|(i, label)| (*i, tr(label).into_owned()))
            .collect();
        main_tabs(ui, &mut self.page, &tabs);
    }
}
