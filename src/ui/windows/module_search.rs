//! 模块/句柄搜索窗口状态与渲染。

use super::*;

pub struct ModSearchState {
    pub kind: usize,
    pub keyword: String,
    pub workers: String,
    pub status: String,
    pub job: Option<OneShot<Result<Vec<Vec<String>>, crate::application::error::AppError>>>,
    pub progress: Option<std::sync::Arc<crate::windows::system::mod_search::ModSearchProgress>>,
}

impl Default for ModSearchState {
    fn default() -> Self {
        Self {
            kind: 0,
            keyword: String::new(),
            workers: "8".into(),
            status: String::new(),
            job: None,
            progress: None,
        }
    }
}

impl Drop for ModSearchState {
    fn drop(&mut self) {
        if let Some(progress) = &self.progress {
            progress.cancel();
        }
    }
}

impl App {
    pub(super) fn start_mod_search(&mut self, s: &mut ModSearchState) {
        if s.job.is_some() {
            return;
        }
        let keyword = s.keyword.trim().to_owned();
        if keyword.is_empty() {
            s.status = t!("mod_search_enter_keyword").to_string();
            return;
        }
        let workers = s.workers.trim().parse::<usize>().unwrap_or(8).clamp(1, 32);
        let kind = s.kind.min(2);
        let progress =
            std::sync::Arc::new(crate::windows::system::mod_search::ModSearchProgress::new());
        let request = crate::application::check::ModSearchRequest {
            kind,
            keyword,
            workers,
            progress: progress.clone(),
            wake: self.background_wake(),
            origin: None,
        };
        s.progress = Some(progress);
        s.status = t!("mod_search_searching").to_string();
        s.job = self.execute_user(Ok(request)).submitted_value();
        self.table_selected.remove("win-modsearch");
        self.table_row_selection.remove("win-modsearch");
        self.table_cell_selection.remove("win-modsearch");
    }

    pub(super) fn poll_mod_search(&mut self, s: &mut ModSearchState) {
        let outcome = match s.job.as_mut() {
            Some(job) => match job.poll() {
                OneShotPoll::Pending => None,
                OneShotPoll::Ready(result) => Some(result),
                OneShotPoll::Failed => Some(Err(crate::application::error::AppError::Background(
                    crate::application::error::BackgroundError::Panicked,
                ))),
            },
            None => None,
        };
        let Some(result) = outcome else {
            return;
        };
        s.job = None;
        s.progress = None;
        match result {
            Ok(rows) => {
                let count = rows.len();
                if let Some(table) = self.data.table_mut("modSearch") {
                    table.rows = rows;
                }
                self.table_selected.remove("win-modsearch");
                self.table_row_selection.remove("win-modsearch");
                self.table_cell_selection.remove("win-modsearch");
                s.status = format!("{} {count} {}", t!("completed_found"), t!("results"));
                log::info!("Module/handle search completed");
            }
            Err(error) => {
                if let Some(table) = self.data.table_mut("modSearch") {
                    table.rows.clear();
                }
                log::error!("Module/handle search failed: {error}");
                s.status = t!("mod_search_failed", error = error.to_string()).to_string();
            }
        }
    }

    pub(super) fn modsearch_window(&mut self, ui: &mut Ui<'_>, s: &mut ModSearchState) {
        self.poll_mod_search(s);
        let running = s.job.is_some();
        if running {
            ui.request_repaint_after(std::time::Duration::from_millis(100));
        }
        let refresh_requested = std::mem::take(&mut self.pending_mod_search_refresh);
        let mut start = refresh_requested;
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            ui.text(t!("type_2"));
            ui.select(
                &mut s.kind,
                &[
                    (0, t!("modules_and_handles")),
                    (1, t!("module")),
                    (2, t!("handle")),
                ],
            )
            .small()
            .w(110);
            ui.text(t!("keyword"));
            let submitted = ui
                .text_input(&mut s.keyword)
                .placeholder(t!("e_g_ntdll_dll_device_harddiskvolume"))
                .small()
                .w_fill()
                .autofocus()
                .submitted();
            ui.text(t!("threads_3"));
            ui.text_input(&mut s.workers).small().w(56);
            let clicked = ui
                .button(t!("search").to_string())
                .primary()
                .small()
                .disabled(running)
                .clicked();
            if (clicked || submitted) && !running {
                start = true;
            }
        });
        if start && !running {
            self.start_mod_search(s);
        }
        self.table_pane(ui, "win-modsearch", "modSearch", true);
        ui.separator();
        ui.row()
            .w_fill()
            .h(24.0)
            .gap(8)
            .items_center()
            .children(|ui| {
                if !s.status.is_empty() {
                    ui.text(&s.status).text_sm().muted().truncate();
                }
                ui.spacer();
                if let Some(progress) = &s.progress {
                    let (done, total) = progress.snapshot();
                    let fraction = (total > 0).then(|| done as f64 / total as f64);
                    crate::ui::controls::progress::progress_bar(
                        ui,
                        fraction.unwrap_or(0.0) as f32,
                        Sizing::Fixed(200.0),
                        8.0,
                    );
                    if total > 0 {
                        ui.text(format!("{done}/{total}")).text_sm().muted().w(64.0);
                    }
                }
            });
    }
}
