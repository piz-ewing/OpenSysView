use crate::messages::tr;
use cpui::t;
use cpui::{Color, FileDialog, Key, Theme, Ui};

use crate::app::App;
use crate::ui::controls::menu::{self, MenuEntry, MenuItemSpec, MenuSpec};
use crate::ui::toast::ToastMessage;

mod commands;

fn console_level_color(level: &str) -> Option<Color> {
    match level {
        "ERROR" => Some(Color::hex(0xff6b6b)),
        "WARN" => Some(Color::hex(0xf0c674)),
        "INFO" => Some(Color::hex(0x7ec8e3)),
        "DEBUG" => Some(Color::hex(0xb39ddb)),
        "TRACE" => Some(Color::hex(0x9e9e9e)),
        _ => None,
    }
}

fn console_level_span(line: &str) -> Option<(usize, usize, Color)> {
    let start = line.find("] ")? + 2;
    let rest = &line[start..];
    for level in ["ERROR", "WARN", "INFO", "DEBUG", "TRACE"] {
        if rest.starts_with(level)
            && let Some(color) = console_level_color(level)
        {
            return Some((start, start + level.len(), color));
        }
    }
    None
}

const CONSOLE_BG: Color = Color::hex(0x293134);
const CONSOLE_TEXT: Color = Color::hex(0xd6dde1);

fn linear_channel(channel: f32) -> f32 {
    let channel = channel.clamp(0.0, 1.0);
    if channel <= 0.04045 {
        channel / 12.92
    } else {
        ((channel + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(color: Color) -> f32 {
    0.2126 * linear_channel(color.r)
        + 0.7152 * linear_channel(color.g)
        + 0.0722 * linear_channel(color.b)
}

/// Builds a selection band from the active theme accent that stays legible on the console surface.
fn console_selection_color(theme: &Theme) -> Color {
    let background = relative_luminance(CONSOLE_BG);
    // Lift very dark accents so their hue survives blending over the dark console background.
    let accent = if relative_luminance(theme.accent) < 0.16 {
        theme.accent.mix(Color::hex(0xffffff), 0.22)
    } else {
        theme.accent
    };
    let accent_luminance = relative_luminance(accent);
    let target = 0.14;
    let alpha = if accent_luminance > background {
        ((target - background) / (accent_luminance - background)).clamp(0.28, 0.60)
    } else {
        0.42
    };
    accent.alpha(alpha)
}

impl App {
    pub fn render_console(&mut self, ui: &mut Ui<'_>) {
        let lines: Vec<String> = self
            .console_output
            .iter()
            .map(|line| tr(line).into_owned())
            .collect();
        let full_text = lines.join("\n");
        let mut console_theme = ui.theme();
        console_theme.selection = console_selection_color(&console_theme);
        ui.column()
            .w_fill()
            .h_fill()
            .gap(0)
            .bg(CONSOLE_BG)
            .children(|ui| {
                ui.with_theme(console_theme, |ui| {
                    let output_response = ui
                        .column()
                        .w_fill()
                        .h_fill()
                        .gap(0)
                        .p(6)
                        .selectable_text()
                        .children(|ui| {
                            ui.scroll().w_fill().h_fill().stick_to_end().children(|ui| {
                                ui.rich_text::<()>(|t| {
                                    for (index, line) in lines.iter().enumerate() {
                                        if index > 0 {
                                            t.text("\n").mono();
                                        }
                                        match console_level_span(line) {
                                            Some((start, end, color)) => {
                                                if start > 0 {
                                                    t.text(&line[..start]).mono();
                                                }
                                                t.text(&line[start..end]).mono().text_color(color);
                                                if end < line.len() {
                                                    t.text(&line[end..]).mono();
                                                }
                                            }
                                            None => {
                                                t.text(line).mono();
                                            }
                                        }
                                    }
                                })
                                .text_sm()
                                .text_color(CONSOLE_TEXT)
                                .w_fill()
                                .selectable()
                                .response()
                            })
                        });
                    let action = menu::context_menu_spec_lazy(ui, &output_response, || {
                        let mut spec = MenuSpec::new();
                        spec.entries.push(MenuEntry::Item(MenuItemSpec::new(
                            "copy",
                            t!("copy").to_string(),
                        )));
                        spec.entries.push(MenuEntry::Separator);
                        spec.entries.push(MenuEntry::Item(MenuItemSpec::new(
                            "export",
                            t!("export").to_string(),
                        )));
                        spec
                    });
                    match action.as_deref() {
                        Some("copy") => {
                            ui.copy_text(full_text.clone());
                            self.toast =
                                Some(ToastMessage::info(t!("copied_to_clipboard").to_string()));
                        }
                        Some("export") => {
                            self.pending_console_export = Some(full_text.clone());
                            let stamp = crate::services::system::timestamp();
                            ui.show_file_dialog(
                                "console-export",
                                FileDialog::save_file()
                                    .title(t!("export").to_string())
                                    .filter("TXT", &["txt"])
                                    .file_name(format!("OpenSysView-Console-{stamp}.txt")),
                            );
                        }
                        _ => {}
                    }
                });
                ui.row()
                    .w_fill()
                    .h(37)
                    .gap(8)
                    .px(8)
                    .items_center()
                    .bg(Color::hex(0xf0f0f0))
                    .children(|ui| {
                        ui.text(">").mono().font_semibold();
                        let input_response = ui
                            .text_input(&mut self.console_input)
                            .placeholder("")
                            .mono()
                            .small()
                            .w_fill()
                            .response();
                        let submitted = input_response.submitted();
                        let input_focused = input_response.focused();
                        if input_focused {
                            if ui.take_key(Key::Up) && !self.console_history.is_empty() {
                                let next = match self.console_hist_idx {
                                    Some(index) => index.saturating_sub(1),
                                    None => self.console_history.len() - 1,
                                };
                                self.console_hist_idx = Some(next);
                                self.console_input =
                                    self.console_history.get(next).cloned().unwrap_or_default();
                            }
                            if ui.take_key(Key::Down)
                                && let Some(index) = self.console_hist_idx
                            {
                                if index + 1 < self.console_history.len() {
                                    let next = index + 1;
                                    self.console_hist_idx = Some(next);
                                    self.console_input =
                                        self.console_history.get(next).cloned().unwrap_or_default();
                                } else {
                                    self.console_hist_idx = None;
                                    self.console_input.clear();
                                }
                            }
                        }
                        if ui.button(t!("command_help")).small().clicked() {
                            self.console_input = ".help".into();
                        }
                        if submitted {
                            let cmd = self.console_input.clone();
                            self.console_input.clear();
                            self.run_console(&cmd);
                        }
                    });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn band(selection: Color) -> Color {
        Color {
            r: selection.r * selection.a + CONSOLE_BG.r * (1.0 - selection.a),
            g: selection.g * selection.a + CONSOLE_BG.g * (1.0 - selection.a),
            b: selection.b * selection.a + CONSOLE_BG.b * (1.0 - selection.a),
            a: 1.0,
        }
    }

    #[test]
    fn console_selection_follows_theme_accent_with_readable_contrast() {
        let mut teal = Theme::dark();
        teal.accent = Color::hex(0x43c7b8);
        let selection = console_selection_color(&teal);
        assert!(selection.g > selection.r && selection.g > selection.b);
        let tinted = band(selection);
        assert!(relative_luminance(tinted) > relative_luminance(CONSOLE_BG));
        assert!(
            (relative_luminance(CONSOLE_TEXT) + 0.05) / (relative_luminance(tinted) + 0.05) > 4.5
        );

        let mut red = teal;
        red.accent = Color::hex(0xef4444);
        let red_selection = console_selection_color(&red);
        assert!(red_selection.r > red_selection.g && red_selection.r > red_selection.b);
        assert_ne!(selection, red_selection);
    }
}
