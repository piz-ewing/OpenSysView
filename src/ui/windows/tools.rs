use super::*;

#[derive(Clone)]
struct TrafficDetailsCache {
    lang: u8,
    mode: usize,
    period_days: u32,
    today: std::sync::Arc<str>,
    revision: u64,
    built_at: std::time::Instant,
    today_upload: u64,
    today_download: u64,
    daily: std::sync::Arc<Vec<(String, u64, u64)>>,
    table: std::sync::Arc<crate::domain::process_details::DetailTable>,
}

pub struct TrafficDetailsState {
    pub chart_type: usize,
    pub period_days: u32,
    pub mode: usize,
    cache: Option<TrafficDetailsCache>,
}

impl Default for TrafficDetailsState {
    fn default() -> Self {
        Self {
            chart_type: 0,
            period_days: 30,
            mode: 0,
            cache: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterRulesKind {
    Etw,
    Callback,
    Intercept,
}

pub struct FilterRulesState {
    pub kind: FilterRulesKind,
    pub field: usize,
    pub condition: usize,
    pub action: usize,
    pub value: String,
    pub selected: Option<usize>,
    pub rules: Vec<crate::app::MonitorRule>,
    applied_rules: Vec<crate::app::MonitorRule>,
    pub focus_requested: bool,
}

impl FilterRulesState {
    pub fn new(kind: FilterRulesKind, rules: Vec<crate::app::MonitorRule>) -> Self {
        Self {
            kind,
            field: 0,
            condition: 0,
            action: 0,
            value: String::new(),
            selected: None,
            applied_rules: rules.clone(),
            rules,
            focus_requested: false,
        }
    }

    pub fn is_dirty(&self) -> bool {
        self.rules != self.applied_rules
    }

    pub fn mark_applied(&mut self) {
        self.applied_rules.clone_from(&self.rules);
    }
}

pub struct LocalIpState {
    pub text: String,
}

impl LocalIpState {
    fn load() -> Self {
        Self {
            text: local_ip_text(),
        }
    }
}

fn local_ip_text() -> String {
    let lines = crate::windows::network::network::adapter_addresses()
        .into_iter()
        .filter(|(_, address)| !address.trim().is_empty())
        .map(|(label, address)| format!("{label}: {address}"))
        .collect::<Vec<_>>();
    if lines.is_empty() {
        t!("no_local_ip").to_string()
    } else {
        lines.join("\n")
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_traffic_chart(
    p: &mut Painter<'_>,
    data: &[(String, u64, u64)],
    line_chart: bool,
    upload_color: Color,
    download_color: Color,
    foreground: Color,
    muted: Color,
    grid_color: Color,
    upload_label: &str,
    download_label: &str,
) {
    let (width, height) = p.size();
    if width <= 0.0 || height <= 0.0 {
        return;
    }
    let label_font = Font::ui(9.5);
    let left = 78.0;
    let right = 12.0;
    let top = 22.0;
    let bottom = 22.0;
    let plot_w = (width - left - right).max(1.0);
    let plot_h = (height - top - bottom).max(1.0);
    let max_value = data
        .iter()
        .map(|(_, upload, download)| (*upload).max(*download))
        .max()
        .unwrap_or(0)
        .max(1);
    for step in 0..=4 {
        let ratio = step as f32 / 4.0;
        let y = top + plot_h * (1.0 - ratio);
        p.line((left, y), (left + plot_w, y), 1.0, grid_color);
        let value = (max_value as f64 * ratio as f64) as u64;
        let text = crate::domain::common::format_size(value);
        let text_w = p.measure(label_font, &text);
        p.text(label_font, (left - text_w - 6.0, y - 5.0), text, muted);
    }
    p.line((left, top), (left, top + plot_h), 1.0, grid_color);
    p.line(
        (left, top + plot_h),
        (left + plot_w, top + plot_h),
        1.0,
        grid_color,
    );
    let count = data.len();
    if count == 0 {
        return;
    }
    let slot = plot_w / count as f32;
    if line_chart {
        for (series, color) in [(0u8, upload_color), (1u8, download_color)] {
            let mut previous: Option<(f32, f32)> = None;
            for (index, (_, upload, download)) in data.iter().enumerate() {
                let value =
                    (if series == 0 { *upload } else { *download }) as f32 / max_value as f32;
                let x = left + slot * (index as f32 + 0.5);
                let y = top + plot_h * (1.0 - value);
                if let Some(previous) = previous {
                    p.line(previous, (x, y), 1.5, color);
                }
                p.circle((x, y), 2.0, 1.0, color);
                previous = Some((x, y));
            }
        }
    } else {
        let bar_w = (slot * 0.32).clamp(1.0, 8.0);
        for (index, (_, upload, download)) in data.iter().enumerate() {
            let center = left + slot * (index as f32 + 0.5);
            let upload_h = plot_h * (*upload as f32 / max_value as f32);
            let download_h = plot_h * (*download as f32 / max_value as f32);
            if upload_h > 0.0 {
                p.rect(
                    Rect::new(
                        center - bar_w - 0.5,
                        top + plot_h - upload_h,
                        bar_w,
                        upload_h,
                    ),
                    upload_color,
                );
            }
            if download_h > 0.0 {
                p.rect(
                    Rect::new(center + 0.5, top + plot_h - download_h, bar_w, download_h),
                    download_color,
                );
            }
        }
    }
    let label_step = (count / 6).max(1);
    for (index, (key, _, _)) in data.iter().enumerate() {
        if index % label_step != 0 && index + 1 != count {
            continue;
        }
        let text = crate::services::traffic::short_day_label(key);
        let text_w = p.measure(label_font, &text);
        let x = (left + slot * (index as f32 + 0.5) - text_w / 2.0)
            .clamp(left, (left + plot_w - text_w).max(left));
        p.text(label_font, (x, top + plot_h + 6.0), text, muted);
    }
    let legend_y = 4.0;
    let download_w = p.measure(label_font, download_label);
    let upload_w = p.measure(label_font, upload_label);
    let legend_right = left + plot_w;
    let download_text_x = legend_right - download_w;
    let download_box_x = download_text_x - 14.0;
    let upload_text_x = download_box_x - 18.0 - upload_w;
    let upload_box_x = upload_text_x - 14.0;
    p.rect(
        Rect::new(upload_box_x, legend_y + 2.0, 9.0, 9.0),
        upload_color,
    );
    p.text(
        label_font,
        (upload_text_x, legend_y),
        upload_label,
        foreground,
    );
    p.rect(
        Rect::new(download_box_x, legend_y + 2.0, 9.0, 9.0),
        download_color,
    );
    p.text(
        label_font,
        (download_text_x, legend_y),
        download_label,
        foreground,
    );
}

impl App {
    pub(crate) fn open_traffic_details(&mut self, ui: &mut Ui<'_>) {
        let title = t!("traffic_recent_title").to_string();
        self.open_window_kind(
            ui,
            &title,
            1040.0,
            700.0,
            WindowKind::TrafficDetails(TrafficDetailsState::default()),
        );
    }

    pub(crate) fn open_filter_rules(&mut self, ui: &mut Ui<'_>, kind: FilterRulesKind) {
        if let Some(window) = self.windows.values_mut().find(|window| {
            matches!(
                &window.kind,
                WindowKind::FilterRules(s) if s.kind == kind
            )
        }) {
            if let WindowKind::FilterRules(s) = &mut window.kind {
                s.focus_requested = true;
            }
            return;
        }
        let (title, rules) = match kind {
            FilterRulesKind::Etw => (
                t!("etw_filter_rules_title").to_string(),
                self.k_etw_rules.clone(),
            ),
            FilterRulesKind::Callback => (
                t!("callback_filter_rules_title").to_string(),
                self.k_cb_rules.clone(),
            ),
            FilterRulesKind::Intercept => (
                t!("intercept_rules_title").to_string(),
                self.k_int_rules.clone(),
            ),
        };
        self.open_window_kind(
            ui,
            &title,
            760.0,
            520.0,
            WindowKind::FilterRules(FilterRulesState::new(kind, rules)),
        );
    }

    pub(crate) fn open_local_ip(&mut self, ui: &mut Ui<'_>) {
        let title = t!("local_ip").to_string();
        self.open_window_kind(
            ui,
            &title,
            420.0,
            320.0,
            WindowKind::LocalIp(LocalIpState::load()),
        );
    }

    pub(super) fn local_ip_window(&mut self, ui: &mut Ui<'_>, s: &mut LocalIpState) {
        let mut refresh = false;
        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if ui
                    .button(t!("refresh"))
                    .icon(IconName::Refresh)
                    .small()
                    .clicked()
                {
                    refresh = true;
                }
                ui.spacer();
                if ui.button(t!("close")).clicked() {
                    ui.close_window();
                }
            });
            ui.separator();
            ui.text_input(&mut s.text)
                .multiline(16)
                .read_only()
                .mono()
                .w_fill()
                .h_fill();
        });
        if refresh {
            s.text = local_ip_text();
        }
    }

    pub(super) fn traffic_details_window(
        &mut self,
        ui: &mut Ui<'_>,
        window_id: u64,
        s: &mut TrafficDetailsState,
    ) {
        let theme = ui.theme();
        let danger = theme.danger;
        let success = theme.success;
        let foreground = theme.foreground;
        let muted = theme.muted_foreground;
        let grid_color = theme.border_strong;
        let max_days = crate::services::traffic::HISTORY_DAYS as u32;
        if s.period_days == 0 {
            s.period_days = 30;
        }
        s.period_days = s.period_days.clamp(1, max_days);
        let today = crate::services::traffic::today_key();
        let period = s.period_days as usize;
        let mode = if s.mode == 0 {
            crate::services::traffic::TrafficMode::Process
        } else {
            crate::services::traffic::TrafficMode::Endpoint
        };
        let history_revision = {
            let history = self
                .traffic_history
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            history.revision()
        };
        let stale = s.cache.as_ref().is_none_or(|cache| {
            cache.lang != self.lang
                || cache.mode != s.mode
                || cache.period_days != s.period_days
                || cache.today != today
                || (cache.revision != history_revision
                    && cache.built_at.elapsed() >= std::time::Duration::from_secs(1))
        });
        if stale {
            let (today_upload_bytes, today_download_bytes, daily, aggregates) = {
                let history = self
                    .traffic_history
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                let (upload, download) = history.day_totals(&today);
                (
                    upload,
                    download,
                    history.daily_totals(mode, period, &today),
                    history.aggregate(mode, period, &today),
                )
            };
            let date_text = format!("{} {}", period, t!("days"));
            let name_header = if s.mode == 0 {
                t!("process").to_string()
            } else {
                t!("ip_port").to_string()
            };
            let mut rows = Vec::with_capacity(aggregates.len());
            let mut row_icons = serde_json::Map::new();
            for (index, row) in aggregates.iter().enumerate() {
                let pids = row
                    .pids
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                rows.push(vec![
                    (index + 1).to_string(),
                    row.name.clone(),
                    pids,
                    date_text.clone(),
                    crate::domain::common::format_size(row.upload),
                    crate::domain::common::format_size(row.download),
                    row.path.clone(),
                ]);
                let path = row.path.trim();
                if path.is_empty() || path == "-" {
                    continue;
                }
                let icon_key = if let Some(pid) = row.pids.first().copied() {
                    format!("traffic-pid-{pid}")
                } else {
                    format!("traffic-path-{path}")
                };
                let has_icon = if self.icons.get(&icon_key).is_some() {
                    true
                } else {
                    let icon = row
                        .pids
                        .first()
                        .copied()
                        .and_then(|pid| {
                            process_properties::process_icon_for_pid(&self.processes, pid)
                        })
                        .or_else(|| crate::windows::process::process_icons::icon_for_path(path))
                        .or_else(|| self.icons.get("procs/app.png"));
                    self.icons.set_external(&icon_key, icon)
                };
                if has_icon {
                    row_icons.insert(index.to_string(), serde_json::Value::String(icon_key));
                }
            }
            let table = crate::domain::process_details::DetailTable {
                columns: vec![
                    (t!("rank").to_string(), 55.0),
                    (name_header, 210.0),
                    (t!("pid").to_string(), 130.0),
                    (t!("stats_period").to_string(), 80.0),
                    (t!("upload").to_string(), 100.0),
                    (t!("download").to_string(), 100.0),
                    (t!("process_path").to_string(), 330.0),
                ],
                rows,
                depths: Vec::new(),
                row_classes: Vec::new(),
                cell_classes: Vec::new(),
                mono_cols: vec![4, 5],
                row_keys: Vec::new(),
                icon_col: Some(if s.mode == 0 { 1 } else { 6 }),
                row_icons: serde_json::Value::Object(row_icons),
                striped: true,
            };
            s.cache = Some(TrafficDetailsCache {
                lang: self.lang,
                mode: s.mode,
                period_days: s.period_days,
                today: std::sync::Arc::clone(&today),
                revision: history_revision,
                built_at: std::time::Instant::now(),
                today_upload: today_upload_bytes,
                today_download: today_download_bytes,
                daily: std::sync::Arc::new(daily),
                table: std::sync::Arc::new(table),
            });
        }
        let (today_upload_bytes, today_download_bytes, daily, table) = {
            let cache = s.cache.as_ref().expect("traffic cache initialized");
            (
                cache.today_upload,
                cache.today_download,
                std::sync::Arc::clone(&cache.daily),
                std::sync::Arc::clone(&cache.table),
            )
        };
        let today_upload = crate::domain::common::format_size(today_upload_bytes);
        let today_download = crate::domain::common::format_size(today_download_bytes);
        let host = format!("traffic-details-{window_id}");
        let mut clear = false;

        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(format!("{}:", t!("chart_type")));
                let chart_options = [
                    (0usize, t!("bar_chart").to_string()),
                    (1usize, t!("line_chart").to_string()),
                ];
                ui.select(&mut s.chart_type, &chart_options).small().w(96.0);
                ui.text(format!("{}:", t!("stats_period")));
                ui.number_input(&mut s.period_days, 1..=max_days)
                    .small()
                    .w(96.0);
                ui.text(t!("days"));
                ui.radio(&mut s.mode, 0, t!("by_process").to_string());
                ui.radio(&mut s.mode, 1, t!("by_ip_port").to_string());
                ui.spacer();
                ui.text(format!("{}:", t!("today_upload")));
                ui.text(today_upload.clone()).text_color(danger);
                ui.text(format!("{}:", t!("today_download")));
                ui.text(today_download.clone()).text_color(success);
            });
            let line_chart = s.chart_type == 1;
            let upload_label = t!("upload").to_string();
            let download_label = t!("download").to_string();
            let chart_daily = std::sync::Arc::clone(&daily);
            ui.canvas(Sizing::FILL, 190.0).paint(move |p| {
                draw_traffic_chart(
                    p,
                    &chart_daily,
                    line_chart,
                    danger,
                    success,
                    foreground,
                    muted,
                    grid_color,
                    &upload_label,
                    &download_label,
                );
            });

            self.detail_table(ui, &host, table.as_ref(), None, true);
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.spacer();
                if ui.button(t!("clear_stats")).small().clicked() {
                    clear = true;
                }
                if ui.button(t!("close")).small().clicked() {
                    ui.close_window();
                }
            });
        });
        if clear {
            self.clear_traffic_history();
        }
    }
}
