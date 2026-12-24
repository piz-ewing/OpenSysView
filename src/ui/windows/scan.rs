use super::*;

pub struct PortScanState {
    pub targets: String,
    pub subnets: Vec<String>,
    pub subnet_choice: usize,
    pub ports: String,
    pub resolve_hostname: bool,
    pub probe_alive: bool,
    pub threads: u32,
    pub timeout_ms: u32,
    pub group_by_ip: bool,
    pub status: String,
    pub results: Vec<crate::windows::network::network::PortScanResult>,
    pub table: crate::domain::process_details::DetailTable,
    pub truncated: bool,
    pub progress_fraction: f64,
    pub pending: Option<
        OneShot<
            Result<
                Vec<crate::windows::network::network::PortScanResult>,
                crate::application::error::AppError,
            >,
        >,
    >,
    pub progress: Option<std::sync::Arc<crate::windows::network::network::PortScanProgress>>,
}

fn port_scan_table() -> crate::domain::process_details::DetailTable {
    let ip = t!("ip_address").to_string();
    let host = t!("hostname").to_string();
    let port = t!("port_header").to_string();
    let service = t!("service").to_string();
    let banner = t!("banner_info").to_string();
    crate::domain::process_details::DetailTable::new(
        &[
            (ip.as_str(), 150.0),
            (host.as_str(), 180.0),
            (port.as_str(), 80.0),
            (service.as_str(), 130.0),
            (banner.as_str(), 360.0),
        ],
        &[0, 2],
    )
}

fn port_scan_rows(
    results: &[crate::windows::network::network::PortScanResult],
) -> Vec<Vec<String>> {
    results
        .iter()
        .map(|result| {
            vec![
                result.ip.clone(),
                result.hostname.clone(),
                result.port.to_string(),
                result.service.clone(),
                if result.banner.is_empty() {
                    "-".into()
                } else {
                    result.banner.clone()
                },
            ]
        })
        .collect()
}

impl Default for PortScanState {
    fn default() -> Self {
        Self {
            targets: String::new(),
            subnets: crate::windows::network::network::local_subnets(),
            subnet_choice: 0,
            ports: "22,80,135,139,443,445,3389,8080".into(),
            resolve_hostname: true,
            probe_alive: false,
            threads: 512,
            timeout_ms: 800,
            group_by_ip: false,
            status: String::new(),
            results: Vec::new(),
            table: port_scan_table(),
            truncated: false,
            progress_fraction: 0.0,
            pending: None,
            progress: None,
        }
    }
}

impl Drop for PortScanState {
    fn drop(&mut self) {
        if let Some(progress) = &self.progress {
            progress.cancel();
        }
    }
}

impl App {
    pub(crate) fn open_port_scan(&mut self, ui: &mut Ui<'_>) {
        let title = t!("port_scan").to_string();
        self.open_window_kind(
            ui,
            &title,
            920.0,
            640.0,
            WindowKind::PortScan(PortScanState::default()),
        );
    }

    pub fn open_scan_editor(
        &mut self,
        ui: &mut Ui<'_>,
        position: Option<crate::ui::pages::scanner::ScanEditPosition>,
    ) {
        if let Some((pid, base, _)) = self.scan_mem_target() {
            let address = match position {
                Some(crate::ui::pages::scanner::ScanEditPosition::Memory(address)) => address,
                _ => base,
            };
            self.open_memrw_at(ui, Some(pid), Some(address));
        } else {
            let offset = match position {
                Some(crate::ui::pages::scanner::ScanEditPosition::File(offset)) => offset,
                _ => 0,
            };
            let path = self.scan_path.clone();
            self.open_filerw_at(ui, path, offset);
        }
    }

    pub(super) fn port_scan_window(
        &mut self,
        ui: &mut Ui<'_>,
        window_id: u64,
        s: &mut PortScanState,
    ) {
        let outcome = match s.pending.as_mut() {
            Some(job) => match job.poll() {
                OneShotPoll::Pending => None,
                OneShotPoll::Ready(result) => Some(result),
                OneShotPoll::Failed => Some(Err(crate::application::error::AppError::Background(
                    crate::application::error::BackgroundError::Panicked,
                ))),
            },
            None => None,
        };
        if let Some(result) = outcome {
            let truncated = s
                .progress
                .as_ref()
                .is_some_and(|progress| progress.is_truncated());
            s.pending = None;
            s.progress = None;
            match result {
                Ok(results) => {
                    let count = results.len();
                    s.truncated = truncated;
                    s.table.rows = port_scan_rows(&results);
                    s.results = results;
                    s.progress_fraction = 1.0;
                    let mut status = t!("scan_complete", count = count).to_string();
                    if truncated {
                        status.push_str(" · ");
                        status.push_str(&t!("scan_results_truncated").to_string());
                    }
                    s.status = status;
                }
                Err(error) => {
                    s.truncated = false;
                    if matches!(
                        error,
                        crate::application::error::AppError::Background(
                            crate::application::error::BackgroundError::Cancelled
                        )
                    ) {
                        s.status = t!("cancel").to_string();
                    } else {
                        s.results.clear();
                        s.table.rows.clear();
                        s.progress_fraction = 0.0;
                        let detail = crate::application::presenter::format_message(
                            &crate::application::presenter::present_error(&error),
                        );
                        s.status = detail;
                    }
                }
            }
        }
        let running = s.pending.is_some();
        if running {
            if let Some(progress) = &s.progress {
                let (done, total) = progress.snapshot();
                if total > 0 {
                    s.progress_fraction = (done as f64 / total as f64).clamp(0.0, 1.0);
                }
            }
            ui.request_repaint_after(std::time::Duration::from_millis(100));
        }
        let mut start = false;
        let host = format!("port-scan-{window_id}");
        ui.column().w_fill().h_fill().gap(6).children(|ui| {
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("ip_domain")).w(80.0);
                ui.text_input(&mut s.targets)
                    .placeholder(t!("target_placeholder"))
                    .small()
                    .w_fill();
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("local_subnet")).w(80.0);
                let options: Vec<(usize, String)> =
                    std::iter::once((0usize, t!("select_local_subnet").to_string()))
                        .chain(
                            s.subnets
                                .iter()
                                .enumerate()
                                .map(|(index, subnet)| (index + 1, subnet.clone())),
                        )
                        .collect();
                let before = s.subnet_choice;
                ui.select(&mut s.subnet_choice, &options).small().w_fill();
                if s.subnet_choice != before && s.subnet_choice > 0 {
                    if let Some(subnet) = s.subnets.get(s.subnet_choice - 1) {
                        s.targets = subnet.clone();
                    }
                }
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("port")).w(80.0);
                ui.text_input(&mut s.ports).small().w_fill();
                ui.checkbox(&mut s.resolve_hostname, t!("resolve_hostname"));
                ui.checkbox(&mut s.probe_alive, t!("probe_alive"));
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                ui.text(t!("threads_3"));
                ui.number_input(&mut s.threads, 1..=2048).small().w(120.0);
                ui.text(t!("timeout"));
                ui.number_input(&mut s.timeout_ms, 50..=10_000)
                    .small()
                    .w(100.0);
                ui.text(t!("ms"));
                ui.checkbox(&mut s.group_by_ip, t!("group_by_ip"));
                ui.spacer();
            });
            self.detail_table(ui, &host, &s.table, None, true);
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                crate::ui::controls::progress::progress_bar(
                    ui,
                    s.progress_fraction as f32,
                    Sizing::FILL,
                    8.0,
                );
                crate::ui::controls::progress::progress_percent(ui, s.progress_fraction as f32);
            });
            ui.row().w_fill().gap(8).items_center().children(|ui| {
                if s.status.is_empty() {
                    ui.text(t!("ready")).text_sm().muted();
                } else {
                    ui.text(s.status.as_str()).text_sm().muted();
                }
                ui.spacer();
                if ui
                    .button(t!("start_scan"))
                    .primary()
                    .small()
                    .disabled(running)
                    .clicked()
                {
                    start = true;
                }
            });
        });
        if start && !running {
            let options = crate::windows::network::network::PortScanOptions {
                targets: s.targets.trim().to_owned(),
                ports: s.ports.trim().to_owned(),
                threads: s.threads as usize,
                timeout_ms: s.timeout_ms as u64,
                resolve_hostname: s.resolve_hostname,
                probe_alive: s.probe_alive,
                group_by_ip: s.group_by_ip,
            };
            let progress =
                std::sync::Arc::new(crate::windows::network::network::PortScanProgress::new());
            let request = crate::application::network::PortScanRequest::new(
                options,
                progress.clone(),
                self.background_wake(),
            )
            .with_origin(crate::application::operation::UiOrigin {
                page: "port_scan",
                entry: "start",
            });
            if let Some(job) = self.execute_user(Ok(request)).submitted_value() {
                s.progress = Some(progress);
                s.progress_fraction = 0.0;
                s.truncated = false;
                s.results.clear();
                s.table.rows.clear();
                s.status = t!("scanning").to_string();
                s.pending = Some(job);
            }
        }
    }
}
