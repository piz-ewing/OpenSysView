use crate::messages::tr;
use cpui::t;
use cpui::{IconName, Style, Ui};

use crate::app::App;
use crate::commands::Command;
use crate::ui::theme;

fn toolbar_icon_name(action: &str, icon_name: Option<&str>) -> IconName {
    if icon_name == Some("Compass") {
        return IconName::Compass;
    }
    match action {
        "run" => IconName::Play,
        "open" => IconName::FolderOpen,
        "save" => IconName::Save,
        "export" => IconName::Download,
        "admin" => IconName::Shield,
        "toggleInvisible" | "runInvisible" => IconName::EyeOff,
        "toggleKernelMode" => IconName::Cpu,
        "backward" => IconName::ArrowLeft,
        "forward" => IconName::ArrowRight,
        "openSettings" => IconName::Settings,
        "refresh" => IconName::Refresh,
        "toggleOntop" => IconName::Pin,
        "featureMap" => IconName::Compass,
        "locateProcess" => IconName::Locate,
        "exit" => IconName::LogOut,
        "manuals" => IconName::Info,
        _ => IconName::Settings,
    }
}

impl App {
    pub fn render_toolbar(&mut self, ui: &mut Ui<'_>) {
        let entries = std::sync::Arc::clone(&self.data.toolbar);
        let spec = theme::spec().toolbar;
        let geek = theme::uses_classic_bitmap_icons();
        let active_theme = ui.theme();
        let dark = active_theme.is_dark();
        // 仅经典浅色保留原有位图图标（缩放时可能发糊）；其余主题/深色统一使用矢量图标。
        let vector_icons = dark || !theme::uses_classic_bitmap_icons();
        let transparent = spec.bg.alpha(0.0);
        // 布局尺寸使用逻辑像素，cpui 的 zoom/DPI 缩放已由渲染层应用；
        // 再除以 scale_factor 会把界面缩放抵消掉，导致工具栏图标不跟随缩放。
        let icon_size = spec.icon_physical;
        let pulse_colors = theme::toolbar_pulse_colors();
        let admin_pulse = self.admin_hint.tick(std::time::Instant::now());
        if admin_pulse.is_some() {
            ui.request_repaint_after(std::time::Duration::from_millis(16));
        }
        ui.row()
            .w_fill()
            .h(spec.height)
            .gap(spec.gap)
            .px(spec.pad_x)
            .items_center()
            .justify_start()
            .bg(spec.bg)
            .backdrop_blur(theme::chrome_blur())
            .children(|ui| {
                for entry in entries.iter() {
                    let Some(obj) = entry.as_object() else {
                        continue;
                    };
                    if obj.get("sep").and_then(|v| v.as_bool()).unwrap_or(false) {
                        ui.row().px(spec.separator_gap).children(|ui| {
                            ui.container(
                                Style::row()
                                    .w(spec.separator_width)
                                    .h(spec.separator_height)
                                    .bg(spec.separator_color),
                            )
                            .children(|_| {});
                        });
                        continue;
                    }
                    let raw_title = obj.get("title").and_then(|v| v.as_str()).unwrap_or("");
                    let action = obj
                        .get("action")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_owned();
                    let title = if action == "admin" && self.elevated {
                        t!("administrator_privileges_active").to_string()
                    } else {
                        tr(raw_title).into_owned()
                    };
                    let img = obj
                        .get(if geek { "geek_img" } else { "img" })
                        .and_then(|v| v.as_str())
                        .or_else(|| obj.get("img").and_then(|v| v.as_str()))
                        .map(str::to_owned);
                    let icon_name = obj
                        .get(if geek { "geek_icon_name" } else { "icon_name" })
                        .and_then(|v| v.as_str())
                        .or_else(|| obj.get("icon_name").and_then(|v| v.as_str()))
                        .map(str::to_owned);
                    let check = obj.get("check").and_then(|v| v.as_str()).map(str::to_owned);
                    let checked = check
                        .as_deref()
                        .map(|c| self.check_state(c))
                        .unwrap_or(false);
                    let bitmap = if vector_icons {
                        None
                    } else {
                        img.as_deref().and_then(|p| self.icons.get(p))
                    };
                    let fallback = toolbar_icon_name(&action, icon_name.as_deref());
                    let pulse = if action == "admin" {
                        admin_pulse.unwrap_or(0.0)
                    } else {
                        0.0
                    };
                    let icon_color = if let Some((normal, active)) = theme::toolbar_icon_colors() {
                        if pulse > 0.0 {
                            normal.mix(pulse_colors.map_or(active, |colors| colors.icon), pulse)
                        } else if checked {
                            active
                        } else {
                            normal
                        }
                    } else if pulse > 0.0 {
                        let target = pulse_colors.map_or(active_theme.accent, |colors| colors.icon);
                        active_theme.foreground.mix(target, pulse)
                    } else if checked {
                        active_theme.accent
                    } else {
                        active_theme.foreground
                    };
                    let mut style = Style::row()
                        .w(spec.button_width)
                        .h(spec.button_height)
                        .items_center()
                        .justify_center()
                        .rounded(spec.button_radius)
                        .bg(if checked {
                            spec.button_checked_bg
                        } else {
                            transparent
                        })
                        .border(
                            1.0,
                            if checked {
                                spec.button_checked_border
                            } else {
                                transparent
                            },
                        );
                    if pulse > 0.0 {
                        let (background, border) = pulse_colors.map_or(
                            (
                                active_theme.accent.alpha(0.18 * pulse),
                                active_theme.accent.alpha(pulse),
                            ),
                            |colors| {
                                (
                                    colors.background.alpha(colors.background.a * pulse),
                                    colors.border.alpha(colors.border.a * pulse),
                                )
                            },
                        );
                        style = style.bg(background).border(1.0, border);
                    }
                    let response = ui
                        .container(style)
                        .hover(move |s| {
                            if checked {
                                s
                            } else {
                                s.bg(spec.button_hover_bg)
                                    .border(1.0, spec.button_hover_border)
                            }
                        })
                        .children_with_response(|ui| {
                            if vector_icons {
                                ui.icon(fallback).size(icon_size).text_color(icon_color);
                            } else if let Some(bitmap) = bitmap.as_ref() {
                                ui.image(bitmap).size(icon_size, icon_size);
                            } else {
                                ui.icon(fallback).size(14).text_color(icon_color);
                            }
                        })
                        .1;
                    ui.tooltip(&response, title.as_str());
                    let clicked = if action == "locateProcess" {
                        response.hovered() && ui.input().pressed && !self.locating
                    } else {
                        response.clicked()
                    };
                    if clicked {
                        if let Some(command) = Command::from_action(&action) {
                            self.dispatch(ui, command);
                        } else {
                            log::warn!("Unknown toolbar action: {action}");
                        }
                    }
                }
            });
    }
}
