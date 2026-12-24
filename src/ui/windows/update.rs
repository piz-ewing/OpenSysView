use super::*;
use crate::services::background::{OneShot, OneShotPoll};
use crate::services::update::{LatestRelease, UpdateCheckError};
use cpui::Align;
use std::time::{Duration, Instant};

pub struct UpdateWindowState {
    job: Option<OneShot<Result<LatestRelease, UpdateCheckError>>>,
    phase: UpdatePhase,
    started_at: Instant,
}

enum UpdatePhase {
    Loading,
    Available(LatestRelease),
    UpToDate,
    Offline,
    Failed(String),
}

enum UpdateAction {
    None,
    Retry,
    OpenUrl(String),
    Close,
}

impl UpdateWindowState {
    fn new() -> Self {
        Self {
            job: None,
            phase: UpdatePhase::Loading,
            started_at: Instant::now(),
        }
    }
}

fn draw_spinner(ui: &mut Ui<'_>, elapsed: Duration, size: f32) {
    let accent = ui.theme().accent;
    let track = ui.theme().border_strong.mix(ui.theme().surface, 0.15);
    let angle = elapsed.as_secs_f32() * 5.0;
    ui.canvas(size, size).paint(move |p| {
        let (width, height) = p.size();
        let center = (width / 2.0, height / 2.0);
        let radius = (width.min(height) / 2.0 - 2.0).max(1.0);
        p.circle(center, radius, 2.0, track);
        let segments = 12;
        let step = std::f32::consts::TAU / segments as f32;
        for index in 0..segments {
            let t = (index + 1) as f32 / segments as f32;
            let from_angle = angle + index as f32 * step;
            let to_angle = from_angle + step * 0.85;
            let (sin_from, cos_from) = from_angle.sin_cos();
            let (sin_to, cos_to) = to_angle.sin_cos();
            p.line(
                (center.0 + cos_from * radius, center.1 + sin_from * radius),
                (center.0 + cos_to * radius, center.1 + sin_to * radius),
                2.0,
                accent.alpha(0.1 + 0.9 * t),
            );
        }
    });
}

fn pill(ui: &mut Ui<'_>, text: &str, foreground: Color, background: Color) {
    ui.container(
        Style::row()
            .px(8.0)
            .py(2.0)
            .rounded(999.0)
            .bg(background)
            .items_center(),
    )
    .children(|ui| {
        ui.text(text).text_sm().text_color(foreground);
    });
}

fn divider(ui: &mut Ui<'_>) {
    let border = ui.theme().border;
    ui.container(Style::row().w_fill().h(1.0).bg(border))
        .children(|_| {});
}

fn update_header(
    ui: &mut Ui<'_>,
    title: impl std::fmt::Display,
    subtitle: impl std::fmt::Display,
    badge: Option<(&str, Color, Color)>,
    source: Option<&str>,
) {
    let theme = ui.theme();
    ui.row()
        .w_fill()
        .items_start()
        .justify_between()
        .gap(10.0)
        .children(|ui| {
            ui.column().w_fill().gap(3.0).children(|ui| {
                ui.row().w_fill().gap(7.0).items_center().children(|ui| {
                    ui.text(title)
                        .font_semibold()
                        .text_size(theme.font_size + 4.0)
                        .text_color(theme.foreground);
                    if let Some((text, foreground, background)) = badge {
                        pill(ui, text, foreground, background);
                    }
                });
                ui.text(subtitle)
                    .w_fill()
                    .text_sm()
                    .text_color(theme.muted_foreground);
            });
            if let Some(source) = source {
                pill(ui, source, theme.muted_foreground, theme.muted);
            }
        });
}

fn update_card(ui: &mut Ui<'_>, centered: bool, content: impl FnOnce(&mut Ui<'_>)) {
    let theme = ui.theme();
    let mut style = Style::column()
        .w_fill()
        .h_fill()
        .gap(10.0)
        .p(14.0)
        .bg(theme.surface)
        .border(1.0, theme.border)
        .rounded(12.0);
    if centered {
        style = style.items_center().justify_center().gap(9.0);
    }
    ui.container(style).children(content);
}

fn update_footer(ui: &mut Ui<'_>, hint: impl std::fmt::Display, buttons: impl FnOnce(&mut Ui<'_>)) {
    let theme = ui.theme();
    ui.container(
        Style::row()
            .w_fill()
            .items_center()
            .justify_between()
            .gap(10.0)
            .px(14.0)
            .py(10.0)
            .bg(theme.muted)
            .border(1.0, theme.border)
            .rounded(8.0),
    )
    .children(|ui| {
        ui.text(hint).text_sm().text_color(theme.muted_foreground);
        ui.row().gap(8.0).items_center().children(buttons);
    });
}

fn display_tag(tag: &str) -> String {
    let trimmed = tag.trim();
    if trimmed.is_empty() {
        "-".to_owned()
    } else if trimmed.starts_with(['v', 'V']) {
        trimmed.to_owned()
    } else {
        format!("v{trimmed}")
    }
}

fn release_notes_text(body: &str) -> String {
    let mut out = String::new();
    for line in body.lines() {
        if out.chars().count() >= 4000 {
            out.push_str("…");
            break;
        }
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            continue;
        }
        let cleaned = trimmed.trim_start_matches('#').trim();
        let cleaned = cleaned
            .strip_prefix("- ")
            .map(|item| format!("• {item}"))
            .unwrap_or_else(|| cleaned.to_owned())
            .replace("**", "")
            .replace('`', "");
        if cleaned.trim().is_empty() {
            if !out.ends_with('\n') && !out.is_empty() {
                out.push('\n');
            }
            continue;
        }
        out.push_str(&cleaned);
        out.push('\n');
    }
    out.trim_end().to_owned()
}

impl App {
    pub fn open_update_window(&mut self, ui: &mut Ui<'_>) {
        let mut state = UpdateWindowState::new();
        self.start_update_job(&mut state);
        let title = t!("update_check_title").to_string();
        self.open_window_kind(ui, &title, 520.0, 420.0, WindowKind::Update(state));
    }

    fn start_update_job(&mut self, state: &mut UpdateWindowState) {
        state.phase = UpdatePhase::Loading;
        state.started_at = Instant::now();
        let request = crate::application::update::CheckUpdateRequest::new().with_origin(
            crate::application::operation::UiOrigin {
                page: "update",
                entry: "check",
            },
        );
        match self.execute_user(Ok(request)).submitted_value() {
            Some(job) => state.job = Some(job),
            None => state.phase = UpdatePhase::Failed(String::new()),
        }
    }

    pub fn update_window(&mut self, ui: &mut Ui<'_>, state: &mut UpdateWindowState) {
        if let Some(mut job) = state.job.take() {
            match job.poll() {
                OneShotPoll::Pending => state.job = Some(job),
                OneShotPoll::Ready(Ok(release)) => {
                    let current = env!("CARGO_PKG_VERSION");
                    if crate::services::update::is_newer_version(&release.tag, current) {
                        log::info!("Update available: {} ({})", release.tag, release.url);
                        state.phase = UpdatePhase::Available(release);
                    } else {
                        log::info!("Update check: up to date ({current})");
                        state.phase = UpdatePhase::UpToDate;
                    }
                }
                OneShotPoll::Ready(Err(UpdateCheckError::Offline)) => {
                    log::warn!("Update check failed: no network connection");
                    state.phase = UpdatePhase::Offline;
                }
                OneShotPoll::Ready(Err(UpdateCheckError::Failed(message))) => {
                    log::warn!("Update check failed: {message}");
                    state.phase = UpdatePhase::Failed(message);
                }
                OneShotPoll::Failed => {
                    log::warn!("Update check failed: background task failed");
                    state.phase = UpdatePhase::Failed(String::new());
                }
            }
        }
        let current = env!("CARGO_PKG_VERSION");
        let version_label = format!("v{current}");
        let theme = ui.theme();
        let accent = theme.accent;
        let success = theme.success;
        let warning = theme.warning;
        let danger = theme.danger;
        let elapsed = state.started_at.elapsed();
        let loading = matches!(state.phase, UpdatePhase::Loading);
        let mut action = UpdateAction::None;
        ui.column()
            .w_fill()
            .h_fill()
            .gap(12.0)
            .children(|ui| match &state.phase {
                UpdatePhase::Loading => {
                    update_header(
                        ui,
                        t!("update_check_title"),
                        t!("update_subtitle_loading"),
                        None,
                        Some("GitHub Releases"),
                    );
                    update_card(ui, true, |ui| {
                        draw_spinner(ui, elapsed, 20.0);
                        ui.text(t!("update_checking"))
                            .text_sm()
                            .text_color(theme.foreground);
                        ui.text(t!("update_meta_up_to_date", version = current))
                            .text_sm()
                            .text_color(theme.muted_foreground);
                    });
                    update_footer(
                        ui,
                        format!("{}: GitHub Releases", t!("update_repository")),
                        |ui| {
                            if ui.button(t!("close")).outline().clicked() {
                                action = UpdateAction::Close;
                            }
                        },
                    );
                }
                UpdatePhase::Available(release) => {
                    let tag = display_tag(&release.tag);
                    update_header(
                        ui,
                        t!("update_available"),
                        t!("update_subtitle_available"),
                        Some((&tag, accent, accent.alpha(0.12))),
                        Some("GitHub Releases"),
                    );
                    update_card(ui, false, |ui| {
                        ui.row().w_fill().items_center().gap(8.0).children(|ui| {
                            ui.text(t!("update_current_version"))
                                .text_sm()
                                .text_color(theme.muted_foreground);
                            ui.text(format!("v{current}"))
                                .text_sm()
                                .text_color(theme.muted_foreground);
                            ui.text("→").text_sm().text_color(theme.muted_foreground);
                            pill(ui, &tag, accent, accent.alpha(0.12));
                            ui.spacer();
                            let date = release.published_at.get(..10).unwrap_or("");
                            let meta = if date.is_empty() {
                                "Windows x64".to_owned()
                            } else {
                                format!("Windows x64 · {date}")
                            };
                            ui.text(meta).text_sm().text_color(theme.muted_foreground);
                        });
                        divider(ui);
                        ui.column().w_fill().h_fill().gap(6.0).children(|ui| {
                            let release_title = if release.name.trim().is_empty() {
                                display_tag(&release.tag)
                            } else {
                                release.name.trim().to_owned()
                            };
                            ui.row()
                                .w_fill()
                                .items_center()
                                .justify_between()
                                .gap(8.0)
                                .children(|ui| {
                                    ui.text(t!("update_release_notes"))
                                        .font_semibold()
                                        .text_sm()
                                        .text_color(theme.foreground);
                                    ui.text(release_title)
                                        .text_sm()
                                        .text_color(theme.muted_foreground)
                                        .truncate();
                                });
                            let notes = release_notes_text(&release.notes);
                            if notes.is_empty() {
                                ui.text(t!("update_no_release_notes"))
                                    .text_sm()
                                    .text_color(theme.muted_foreground);
                            } else {
                                ui.scroll().w_fill().h_fill().children(|ui| {
                                    ui.text(notes)
                                        .w_fill()
                                        .text_sm()
                                        .text_color(theme.foreground)
                                        .selectable();
                                });
                            }
                        });
                        divider(ui);
                        ui.row().w_fill().items_center().gap(8.0).children(|ui| {
                            ui.text("Windows x64")
                                .text_sm()
                                .text_color(theme.muted_foreground);
                            let asset_name = release
                                .download_url
                                .as_deref()
                                .and_then(|url| reqwest::Url::parse(url).ok())
                                .and_then(|url| {
                                    url.path_segments()
                                        .and_then(|mut segments| segments.next_back())
                                        .map(str::to_owned)
                                })
                                .filter(|name| !name.is_empty())
                                .unwrap_or_else(|| "-".to_owned());
                            ui.text(asset_name)
                                .w_fill()
                                .text_sm()
                                .text_color(theme.foreground)
                                .truncate();
                            ui.text(t!("update_asset_available"))
                                .text_sm()
                                .text_color(success);
                        });
                    });
                    update_footer(
                        ui,
                        format!("{}: GitHub Releases", t!("update_repository")),
                        |ui| {
                            if let Some(download_url) = release.download_url.clone() {
                                if ui.button(t!("update_open_release")).outline().clicked() {
                                    action = UpdateAction::OpenUrl(release.url.clone());
                                }
                                if ui.button(t!("update_download_now")).primary().clicked() {
                                    action = UpdateAction::OpenUrl(download_url);
                                }
                            } else if ui.button(t!("update_open_release")).primary().clicked() {
                                action = UpdateAction::OpenUrl(release.url.clone());
                            }
                        },
                    );
                }
                UpdatePhase::UpToDate => {
                    update_header(
                        ui,
                        t!("update_up_to_date"),
                        t!("update_subtitle_up_to_date"),
                        Some((&version_label, success, success.alpha(0.12))),
                        None,
                    );
                    update_card(ui, true, |ui| {
                        ui.text(t!("update_no_new_update"))
                            .w_fill()
                            .text_align(Align::Center)
                            .font_semibold()
                            .text_size(theme.font_size + 2.0)
                            .text_color(success);
                        ui.text(t!("update_latest_detail"))
                            .w_fill()
                            .text_align(Align::Center)
                            .text_sm()
                            .text_color(theme.muted_foreground);
                        ui.text(t!("update_meta_up_to_date", version = current))
                            .text_sm()
                            .text_color(theme.muted_foreground);
                    });
                    update_footer(ui, t!("update_connected"), |ui| {
                        if ui.button(t!("update_recheck")).outline().clicked() {
                            action = UpdateAction::Retry;
                        }
                        if ui.button(t!("close")).primary().clicked() {
                            action = UpdateAction::Close;
                        }
                    });
                }
                UpdatePhase::Offline => {
                    let offline_badge = t!("update_offline_badge").to_string();
                    update_header(
                        ui,
                        t!("update_offline_title"),
                        t!("update_subtitle_offline"),
                        Some((&offline_badge, warning, warning.alpha(0.12))),
                        None,
                    );
                    update_card(ui, true, |ui| {
                        ui.text(t!("update_network_unavailable"))
                            .w_fill()
                            .text_align(Align::Center)
                            .font_semibold()
                            .text_size(theme.font_size + 2.0)
                            .text_color(warning);
                        ui.text(t!("update_network_detail"))
                            .w_fill()
                            .text_align(Align::Center)
                            .text_sm()
                            .text_color(theme.muted_foreground);
                        ui.text(t!("update_meta_offline", version = current))
                            .text_sm()
                            .text_color(theme.muted_foreground);
                    });
                    update_footer(ui, t!("update_not_connected"), |ui| {
                        if ui.button(t!("close")).outline().clicked() {
                            action = UpdateAction::Close;
                        }
                        if ui.button(t!("update_retry")).primary().clicked() {
                            action = UpdateAction::Retry;
                        }
                    });
                }
                UpdatePhase::Failed(message) => {
                    update_header(
                        ui,
                        t!("update_check_failed"),
                        t!("update_subtitle_failed"),
                        None,
                        Some("GitHub Releases"),
                    );
                    update_card(ui, true, |ui| {
                        ui.text(t!("update_check_failed"))
                            .w_fill()
                            .text_align(Align::Center)
                            .font_semibold()
                            .text_size(theme.font_size + 2.0)
                            .text_color(danger);
                        let detail = if message.trim().is_empty() {
                            t!("update_subtitle_failed").to_string()
                        } else {
                            message.clone()
                        };
                        ui.text(detail)
                            .w_fill()
                            .text_align(Align::Center)
                            .text_sm()
                            .text_color(theme.muted_foreground)
                            .selectable();
                        ui.text(t!("update_meta_up_to_date", version = current))
                            .text_sm()
                            .text_color(theme.muted_foreground);
                    });
                    update_footer(ui, t!("update_repository"), |ui| {
                        if ui.button(t!("close")).outline().clicked() {
                            action = UpdateAction::Close;
                        }
                        if ui.button(t!("update_retry")).primary().clicked() {
                            action = UpdateAction::Retry;
                        }
                    });
                }
            });
        if loading {
            ui.request_repaint_after(Duration::from_millis(33));
        }
        match action {
            UpdateAction::None => {}
            UpdateAction::Retry => self.start_update_job(state),
            UpdateAction::OpenUrl(url) => {
                let _ = self.execute_shell(
                    crate::application::shell::ShellOpenTarget::Url(url),
                    "update",
                    "open_release",
                );
            }
            UpdateAction::Close => ui.close_window(),
        }
    }
}
