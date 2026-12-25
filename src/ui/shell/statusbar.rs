use cpui::t;

use crate::messages::tr;
use cpui::{IconName, Style, Ui};

use crate::app::App;
use crate::commands::Command;
use crate::ui::theme;

impl App {
    pub fn render_statusbar(&mut self, ui: &mut Ui<'_>) {
        let map_open = self.has_feature_map();
        let mut action: Option<Command> = None;
        let spec = theme::spec().statusbar;
        let status_art = theme::statusbar_art(&mut self.icons, spec.height);
        let transparent = spec.bg.alpha(0.0);
        ui.column().w_fill().gap(0).children(|ui| {
            if let Some(line) = spec.top_line {
                ui.container(Style::row().w_fill().h(1.0).bg(line))
                    .children(|_| {});
            }
            ui.row()
                .w_fill()
                .h(spec.height)
                .gap(spec.gap)
                .px(spec.pad_x)
                .items_center()
                .overflow_hidden()
                .bg(spec.bg)
                .children(|ui| {
                    if let Some(art) = status_art.as_ref() {
                        ui.container(
                            Style::row()
                                .absolute()
                                .right(0.0)
                                .bottom(0.0)
                                .w(art.width)
                                .h(art.height),
                        )
                        .children(|ui| {
                            ui.image(&art.bitmap).size(art.width, art.height);
                        });
                    }
                    let items: [(IconName, &str, Command, bool); 4] = [
                        (
                            IconName::Terminal,
                            "OpenSysView 控制台",
                            Command::ToggleConsole,
                            self.console_visible(),
                        ),
                        (IconName::Compass, "功能地图", Command::FeatureMap, map_open),
                        (
                            IconName::Details,
                            "进程属性",
                            Command::ToggleInspector,
                            self.inspector_open && self.page == 0,
                        ),
                        (
                            IconName::Search,
                            "工具搜索",
                            Command::ToolSearch,
                            self.page == 5 && self.rev_tab == 0,
                        ),
                    ];
                    ui.row().gap(spec.icon_gap).items_center().children(|ui| {
                        for (icon, tip, act, checked) in items {
                            let mut style = Style::row()
                                .w(spec.icon_box)
                                .h(spec.icon_box)
                                .items_center()
                                .justify_center()
                                .rounded(spec.icon_box_radius)
                                .bg(if checked {
                                    spec.icon_active_bg
                                } else {
                                    transparent
                                });
                            if checked && let Some(border) = spec.icon_active_border {
                                style = style.border(1.0, border);
                            }
                            let response = ui
                                .container(style)
                                .hover(move |s| if checked { s } else { s.bg(spec.icon_hover_bg) })
                                .children_with_response(|ui| {
                                    ui.icon(icon).size(spec.icon_size).text_color(if checked {
                                        spec.icon_active_color
                                    } else {
                                        spec.icon_color
                                    });
                                })
                                .1;
                            ui.tooltip(&response, tr(tip).as_ref());
                            if response.clicked() {
                                action = Some(act);
                            }
                        }
                    });
                    ui.container(
                        Style::row()
                            .w(1.0)
                            .h(spec.divider_height)
                            .bg(spec.divider_color),
                    )
                    .children(|_| {});
                    ui.text(&self.status_summary)
                        .text_size(spec.summary_size)
                        .text_color(spec.fg);
                    ui.spacer();
                    if self.elevated {
                        ui.container(
                            Style::row()
                                .h(spec.icon_box)
                                .px(6.0)
                                .items_center()
                                .rounded(spec.icon_box_radius)
                                .bg(spec.icon_active_bg)
                                .border(1.0, spec.icon_active_border.unwrap_or(spec.divider_color)),
                        )
                        .children(|ui| {
                            ui.text(t!("drop_files_hint"))
                                .text_size(spec.summary_size)
                                .text_color(spec.icon_active_color);
                        });
                    }
                });
        });
        if let Some(act) = action {
            self.dispatch(ui, act);
        }
    }
}
