//! 后台数据任务提交、轮询与结果合入。

use super::*;

fn kernel_table_row_classes(rows: &[Vec<String>]) -> Option<serde_json::Value> {
    let mut classes = serde_json::Map::new();
    for (index, row) in rows.iter().enumerate() {
        if row
            .iter()
            .any(|cell| cell.trim_start().starts_with('!'))
        {
            classes.insert(
                index.to_string(),
                serde_json::Value::String("row-red".to_owned()),
            );
        }
    }
    (!classes.is_empty()).then_some(serde_json::Value::Object(classes))
}

fn kernel_symbol_table_for_table_key(
    key: &str,
) -> Option<crate::services::background::KernelSymbolTable> {
    use crate::services::background::KernelSymbolTable as Sym;
    use crate::windows::kernel::driver_control::KernelTable;
    match key {
        "notifyCallbacks" => Some(Sym::NotifyCallbacks),
        "notifyTimers" => Some(Sym::NotifyTimers),
        "notifyWorkers" => Some(Sym::NotifyWorkers),
        "notifySysThreads" => Some(Sym::NotifySysThreads),
        "wfpCallouts" => Some(Sym::WfpCallouts),
        "afd" => Some(Sym::NetDispatch(KernelTable::Afd)),
        "tdx" => Some(Sym::NetDispatch(KernelTable::Tdx)),
        "nsiproxy" => Some(Sym::NetDispatch(KernelTable::NsiProxy)),
        "tcpip" => Some(Sym::NetDispatch(KernelTable::Tcpip)),
        "ssdt" => Some(Sym::Ssdt),
        "shadowSsdt" => Some(Sym::ShadowSsdt),
        "ndis" => Some(Sym::Ndis),
        _ => None,
    }
}

#[cfg(test)]
mod kernel_table_row_class_tests {
    use super::*;

    #[test]
    fn kernel_table_anomaly_rows_are_marked_red() {
        let rows = vec![
            vec!["IRP_MJ_CREATE".into(), "0x1".into(), "-".into(), "-".into(), "-".into(), "! outside module .text; Example".into()],
            vec!["IRP_MJ_CLOSE".into(), "0x2".into(), "-".into(), "-".into(), "-".into(), "Example Driver".into()],
        ];
        let classes = kernel_table_row_classes(&rows).expect("anomaly class map");
        let object = classes.as_object().unwrap();
        assert_eq!(object.len(), 1);
        assert_eq!(object.get("0").and_then(|value| value.as_str()), Some("row-red"));
    }
}

#[cfg(test)]
mod auto_signature_job_tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    #[test]
    fn invalidating_process_signatures_cancels_active_and_queued_jobs() {
        let mut app = App::default();
        let (token_tx, token_rx) = mpsc::channel();
        app.auto_signature_job = Some(crate::services::background::OneShot::spawn_cancellable(
            move |cancel| {
                let _ = token_tx.send(cancel.clone());
                while !cancel.is_cancelled() {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Vec::new()
            },
        ));
        app.auto_signature_context = Some(SignatureVerifyContext::Processes {
            targets: Vec::new(),
        });
        app.auto_signature_queue
            .push_back(PendingAutoSignatureVerify {
                paths: vec!["stale.exe".to_owned()],
                context: SignatureVerifyContext::Processes {
                    targets: Vec::new(),
                },
            });
        let cancel = token_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("active job should start");
        app.invalidate_process_signature_auto();
        assert!(app.process_signature_refresh_pending);
        assert!(app.auto_signature_job.is_none());
        assert!(app.auto_signature_context.is_none());
        assert!(app.auto_signature_queue.is_empty());
        assert!(cancel.is_cancelled());
    }

    #[test]
    fn empty_process_list_resets_signature_retry_marker() {
        let mut app = App::default();
        app.processes_revision = 5;
        app.process_signature_seen_revision = 1;
        app.process_signature_requested = Some(42);
        app.ensure_process_signatures_auto();
        assert_eq!(app.process_signature_seen_revision, 5);
        assert!(app.process_signature_requested.is_none());
    }

    #[test]
    fn invalidating_module_signatures_drops_only_that_pid() {
        let mut app = App::default();
        for pid in [7, 8] {
            app.auto_signature_queue
                .push_back(PendingAutoSignatureVerify {
                    paths: vec![format!("m{pid}.dll")],
                    context: SignatureVerifyContext::Modules { pid },
                });
        }
        app.invalidate_module_signature_auto(7);
        assert!(app.module_signature_due.contains(&7));
        assert_eq!(app.auto_signature_queue.len(), 1);
        assert!(matches!(
            app.auto_signature_queue[0].context,
            SignatureVerifyContext::Modules { pid: 8 }
        ));
    }
}

impl App {
    fn auto_signature_pending(&self, matches: impl Fn(&SignatureVerifyContext) -> bool) -> bool {
        self.auto_signature_context
            .as_ref()
            .is_some_and(|context| matches(context))
            || self
                .auto_signature_queue
                .iter()
                .any(|pending| matches(&pending.context))
    }

    fn enqueue_auto_signature(&mut self, paths: Vec<String>, context: SignatureVerifyContext) {
        if paths.is_empty() {
            return;
        }
        self.auto_signature_queue
            .push_back(PendingAutoSignatureVerify { paths, context });
        self.start_next_auto_signature_job();
    }

    fn process_signature_fingerprint(targets: &[ProcessSignatureTarget]) -> u64 {
        let mut keyed: Vec<(u32, Option<u64>, String)> = targets
            .iter()
            .map(|target| {
                (
                    target.pid,
                    target.create_time,
                    signature::normalize_signature_path(&target.path),
                )
            })
            .collect();
        keyed.sort();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(&keyed, &mut hasher);
        std::hash::Hasher::finish(&hasher)
    }

    fn pending_process_signature_fingerprint(&self) -> Option<u64> {
        let fingerprint = |context: &SignatureVerifyContext| match context {
            SignatureVerifyContext::Processes { targets } => {
                Some(Self::process_signature_fingerprint(targets))
            }
            SignatureVerifyContext::Modules { .. } => None,
        };
        self.auto_signature_context
            .as_ref()
            .and_then(fingerprint)
            .or_else(|| {
                self.auto_signature_queue
                    .iter()
                    .find_map(|pending| fingerprint(&pending.context))
            })
    }

    fn cancel_auto_signature_jobs(
        &mut self,
        mut matches: impl FnMut(&SignatureVerifyContext) -> bool,
    ) {
        self.auto_signature_queue
            .retain(|pending| !matches(&pending.context));
        let active_matches = self
            .auto_signature_context
            .as_ref()
            .is_some_and(|context| matches(context));
        if active_matches {
            self.auto_signature_job = None;
            self.auto_signature_context = None;
            self.start_next_auto_signature_job();
        }
    }

    fn cancel_process_signature_auto(&mut self) {
        self.cancel_auto_signature_jobs(|context| {
            matches!(context, SignatureVerifyContext::Processes { .. })
        });
    }

    fn cancel_module_signature_auto(&mut self, pid: u32) {
        self.cancel_auto_signature_jobs(|context| {
            matches!(context, SignatureVerifyContext::Modules { pid: pending } if *pending == pid)
        });
    }

    pub(crate) fn invalidate_module_signature_auto(&mut self, pid: u32) {
        self.cancel_module_signature_auto(pid);
        self.module_signature_due.insert(pid);
    }

    pub(crate) fn invalidate_process_signature_auto(&mut self) {
        self.process_signature_refresh_pending = true;
        self.cancel_process_signature_auto();
    }

    fn start_next_auto_signature_job(&mut self) {
        if self.auto_signature_job.is_some() {
            return;
        }
        let Some(pending) = self.auto_signature_queue.pop_front() else {
            return;
        };
        let wake = self.background_wake();
        self.auto_signature_context = Some(pending.context);
        self.auto_signature_job = Some(
            crate::services::background::OneShot::spawn_cancellable_with_wake(
                move |cancel| {
                    crate::services::signature::verify_signatures(
                        &pending.paths,
                        None,
                        Some(&cancel),
                    )
                },
                wake,
            ),
        );
    }

    pub(super) fn poll_auto_signature_jobs(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(mut job) = self.auto_signature_job.take() else {
            self.start_next_auto_signature_job();
            return;
        };
        match job.poll() {
            OneShotPoll::Pending => self.auto_signature_job = Some(job),
            OneShotPoll::Ready(results) => {
                if let Some(context) = self.auto_signature_context.take() {
                    match context {
                        SignatureVerifyContext::Modules { pid } => {
                            self.store_module_signature_results(pid, &results);
                        }
                        SignatureVerifyContext::Processes { targets } => {
                            self.store_process_signature_results(&targets, &results);
                        }
                    }
                }
                self.start_next_auto_signature_job();
            }
            OneShotPoll::Failed => {
                self.auto_signature_context = None;
                self.start_next_auto_signature_job();
            }
        }
    }

    pub(crate) fn ensure_process_signatures_auto(&mut self) {
        if self.process_signature_seen_revision == self.processes_revision
            && !self.process_signature_refresh_pending
        {
            return;
        }
        let revision = self.processes_revision;
        let force = std::mem::take(&mut self.process_signature_refresh_pending);
        let mut targets = Vec::new();
        process_domain::collect_signature_targets(&self.processes, &mut targets);
        if targets.is_empty() {
            self.cancel_process_signature_auto();
            self.process_signature_requested = None;
            self.process_signature_seen_revision = revision;
            return;
        }
        let fingerprint = Self::process_signature_fingerprint(&targets);
        if !force && self.process_signature_requested == Some(fingerprint) {
            self.process_signature_seen_revision = revision;
            return;
        }
        if self.auto_signature_pending(|context| {
            matches!(context, SignatureVerifyContext::Processes { .. })
        }) {
            if force {
                self.cancel_process_signature_auto();
            } else if self.pending_process_signature_fingerprint() == Some(fingerprint) {
                self.process_signature_seen_revision = revision;
                return;
            } else if self
                .auto_signature_context
                .as_ref()
                .is_some_and(|context| matches!(context, SignatureVerifyContext::Processes { .. }))
            {
                return;
            } else {
                self.cancel_process_signature_auto();
            }
        }
        self.process_signature_seen_revision = revision;
        self.process_signature_requested = Some(fingerprint);
        let mut seen = HashSet::new();
        let paths: Vec<String> = targets
            .iter()
            .filter_map(|target| {
                let normalized = signature::normalize_signature_path(&target.path);
                seen.insert(normalized).then(|| target.path.clone())
            })
            .collect();
        self.enqueue_auto_signature(paths, SignatureVerifyContext::Processes { targets });
    }

    pub(crate) fn ensure_module_signatures_auto(&mut self, pid: u32) {
        if !self.module_signature_due.contains(&pid) {
            return;
        }
        let paths: Vec<String> = {
            let Some(details) = self.proc_details.get(&pid) else {
                return;
            };
            if !details
                .has_loaded_scope(crate::domain::process_details::ProcessDetailsScope::MODULES)
                || self.data_jobs.is_pending(
                    &crate::services::background::DataJobKey::ProcessDetails(
                        pid,
                        crate::domain::process_details::ProcessDetailsScope::MODULES,
                    ),
                )
            {
                return;
            }
            let mut seen = HashSet::new();
            details
                .modules
                .rows
                .iter()
                .filter_map(|row| {
                    let path = row
                        .get(crate::domain::process_details::MODULE_COL_PATH)?
                        .trim();
                    if path.is_empty() || path == "-" {
                        return None;
                    }
                    let normalized = signature::normalize_signature_path(path);
                    seen.insert(normalized).then(|| path.to_owned())
                })
                .collect()
        };
        self.module_signature_due.remove(&pid);
        if self.auto_signature_pending(|context| {
            matches!(context, SignatureVerifyContext::Modules { pid: pending } if *pending == pid)
        }) {
            self.cancel_module_signature_auto(pid);
        }
        if paths.is_empty() {
            return;
        }
        self.enqueue_auto_signature(paths, SignatureVerifyContext::Modules { pid });
    }

    pub(crate) fn submit_signature_verification(
        &mut self,
        pid: u32,
        paths: Vec<String>,
        single: bool,
    ) {
        let request = crate::application::files::VerifySignaturesRequest::new(pid, paths, single);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_net_dispatch_action(
        &mut self,
        host: &str,
        cells: &[String],
        enabled: bool,
    ) {
        let Some(table) = crate::application::kernel::actions::dispatch_table_for_host(host) else {
            return;
        };
        let target = super::kernel_adapter::network_dispatch_target(cells);
        let request = crate::application::network::NetDispatchRequest::new(table, target, enabled);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_spi_action(&mut self, action: crate::windows::network::spi::SpiAction) {
        let request = crate::application::network::SpiActionRequest::new(action);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_wfp_filter_delete(&mut self, filter_id: u64) {
        let request = crate::application::network::WfpFilterDeleteRequest::new(filter_id);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_wfp_clear_blocks(&mut self) {
        let request = crate::application::network::WfpClearBlocksRequest::new();
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_notify_action(
        &mut self,
        cells: &[String],
        action: crate::windows::kernel::driver_control::NotifyAction,
    ) {
        match super::kernel_adapter::notify_action_payload(action, cells) {
            Ok(payload) => self.submit_notify_action_payload(action, payload),
            Err(error) => {
                self.notify_toast(Some(ToastMessage::error(error.to_string())));
            }
        }
    }

    pub(crate) fn submit_notify_action_payload(
        &mut self,
        action: crate::windows::kernel::driver_control::NotifyAction,
        payload: crate::application::kernel::commands::NotifyActionPayload,
    ) {
        let request = crate::application::kernel::NotifyActionRequest::new(action, payload);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_remove_gui_hook(
        &mut self,
        cells: &[String],
        kind: crate::windows::kernel::driver_control::GuiHookKind,
    ) {
        let spec = super::kernel_adapter::gui_hook_spec(kind, cells);
        let request = crate::application::kernel::RemoveGuiHookRequest::new(spec);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_kernel_table_symbols(
        &mut self,
        table: crate::services::background::KernelSymbolTable,
    ) {
        let request = crate::application::kernel::KernelTableSymbolsRequest::new(table);
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_kernel_table_symbols_for_host(&mut self, host: &str) -> bool {
        let Some(key) = self.data.table_key_for(host).map(str::to_owned) else {
            return false;
        };
        let Some(table) = kernel_symbol_table_for_table_key(&key) else {
            return false;
        };
        self.submit_kernel_table_symbols(table);
        true
    }

    pub(crate) fn kernel_mode_action(
        &mut self,
        action: crate::windows::kernel::driver_control::KernelAction,
        target: crate::windows::kernel::driver_control::KernelActionTarget,
    ) -> bool {
        let request =
            crate::application::kernel::KernelActionRequest::new(action, target)
                .with_origin(crate::application::operation::UiOrigin {
                    page: "kernel",
                    entry: "action",
                });
        let completed = self.execute_user(Ok(request)).completed().is_some();
        if completed {
            log::info!("DriverControl::kernel_action({action:?}) completed");
            self.last_refreshed_kernel = None;
        }
        completed
    }

    /// 提交系统回调页的内核操作；实际 IOCTL 由 `DriverControl` 实现，当前 stub 返回权限错误。
    pub(crate) fn submit_net_dispatch_action_job(
        &mut self,
        table: crate::windows::kernel::driver_control::KernelTable,
        target: crate::application::kernel::commands::NetworkDispatchTarget,
        enabled: bool,
    ) {
        use crate::application::kernel::actions;
        use crate::services::background::{DataJobKey, DataJobValue};
        let label = if enabled {
            "启用派遣函数"
        } else {
            "禁用派遣函数"
        };
        let detail = target.detail();
        self.submit_data_job(
            DataJobKey::NetDispatch(table, enabled),
            move || {
                actions::apply_network_dispatch(table, &target, enabled)
                    .map(|()| DataJobValue::NotifyActionDone(format!("{label}: {detail}")))
                    .map_err(crate::application::error::AppError::from)
            },
            true,
        );
    }

    pub(crate) fn submit_spi_action_job(
        &mut self,
        action: crate::windows::network::spi::SpiAction,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let label = action.label();
        self.submit_data_job(
            DataJobKey::SpiAction(action),
            move || {
                let result = match action {
                    crate::windows::network::spi::SpiAction::Remove { is_64, id } => {
                        crate::windows::network::spi::remove_entry(is_64, id)
                            .map(|()| format!("{label}"))
                    }
                    crate::windows::network::spi::SpiAction::BackupAll => {
                        crate::windows::network::spi::backup_all()
                            .map(|count| format!("{label}: {count}"))
                    }
                    crate::windows::network::spi::SpiAction::RestoreAll => {
                        crate::windows::network::spi::restore_all()
                            .map(|count| format!("{label}: {count}"))
                    }
                };
                result.map(DataJobValue::SpiActionDone)
            },
            true,
        );
    }

    pub(crate) fn submit_wfp_filter_delete_job(&mut self, filter_id: u64) {
        use crate::services::background::{DataJobKey, DataJobValue};
        self.submit_data_job(
            DataJobKey::WfpFilterDelete(filter_id),
            move || {
                crate::windows::network::wfp::delete_filter(filter_id)
                    .map(|()| DataJobValue::WfpFilterDeleted)
            },
            true,
        );
    }

    pub(crate) fn submit_wfp_clear_blocks_job(&mut self) {
        use crate::services::background::{DataJobKey, DataJobValue};
        self.submit_data_job(
            DataJobKey::WfpClearBlocks,
            || {
                crate::windows::network::wfp::restore_all_network_access()
                    .map(DataJobValue::WfpBlocksCleared)
            },
            true,
        );
    }

    pub(crate) fn submit_notify_action_job(
        &mut self,
        action: crate::windows::kernel::driver_control::NotifyAction,
        payload: crate::application::kernel::commands::NotifyActionPayload,
    ) {
        use crate::application::kernel::actions;
        use crate::services::background::{DataJobKey, DataJobValue};
        let action_label = action.label();
        let detail = payload.detail(action);
        let detail = if detail.is_empty() {
            "未提供目标".to_owned()
        } else {
            detail
        };
        self.submit_data_job(
            DataJobKey::NotifyAction(action),
            move || {
                actions::apply_notify_action(action, &payload)
                    .map(|()| DataJobValue::NotifyActionDone(format!("{action_label}: {detail}")))
                    .map_err(crate::application::error::AppError::from)
            },
            true,
        );
    }

    /// 提交 GUI 钩子表的内核操作（移除钩子）；实际 IOCTL 由 DriverControl 实现。
    pub(crate) fn submit_remove_gui_hook_job(
        &mut self,
        spec: crate::application::kernel::commands::GuiHookSpec,
    ) {
        use crate::application::kernel::actions;
        use crate::services::background::{DataJobKey, DataJobValue};
        let kind = spec.kind;
        let detail = spec.detail();
        let detail = if detail.is_empty() {
            "未提供目标".to_owned()
        } else {
            detail
        };
        self.submit_data_job(
            DataJobKey::GuiHookAction(kind),
            move || {
                actions::apply_remove_gui_hook(&spec)
                    .map(|()| DataJobValue::GuiHookActionDone(format!("移除钩子: {detail}")))
                    .map_err(crate::application::error::AppError::from)
            },
            true,
        );
    }

    fn kernel_table_symbol_entries(
        &self,
        table: crate::services::background::KernelSymbolTable,
    ) -> Vec<(u64, String)> {
        let Some(def) = self.data.tables.get(table.table_key()) else {
            return Vec::new();
        };
        let path_col = table.path_column();
        def.rows
            .iter()
            .filter_map(|row| {
                let address = table.primary_address(row)?;
                if address < 0x10000 {
                    return None;
                }
                let hint = row.get(path_col).cloned().unwrap_or_default();
                Some((address, hint))
            })
            .collect()
    }

    /// 强加载：下载缺失 PDB 并在后台解析整张内核表的符号。
    pub(crate) fn submit_kernel_table_symbols_job(
        &mut self,
        table: crate::services::background::KernelSymbolTable,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let key = DataJobKey::KernelTableSymbols(table);
        if self.data_jobs.is_pending(&key) {
            self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
            return;
        }
        let entries = self.kernel_table_symbol_entries(table);
        if entries.is_empty() {
            return;
        }
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let symbol_repo = self.k_sym_repo;
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                Ok(DataJobValue::KernelTableSymbols(
                    crate::services::background::resolve_kernel_entries(
                        entries,
                        &cache_dir,
                        symbol_repo,
                    ),
                ))
            },
            false,
        );
        self.notify_toast(Some(ToastMessage::info(t!("memrw_symbols_loading").to_string())));
    }

    /// 弱加载：进入包含内核地址的列表时仅从本地 PDB 缓存解析符号，不触发下载。
    pub(crate) fn schedule_kernel_table_weak_symbols(
        &mut self,
        table: crate::services::background::KernelSymbolTable,
    ) {
        use crate::services::background::{DataJobKey, DataJobValue};
        let entries = self.kernel_table_symbol_entries(table);
        if entries.is_empty() {
            return;
        }
        let key = DataJobKey::KernelTableWeakSymbols(table);
        if self.data_jobs.is_pending(&key) {
            return;
        }
        let cache_dir = self.settings.symbol_cache_dir.clone();
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                let symbols =
                    crate::services::background::resolve_cached_kernel_entries(entries, &cache_dir);
                Ok(DataJobValue::KernelTableSymbols(
                    crate::services::background::SymbolLoadResult {
                        symbols,
                        errors: Vec::new(),
                    },
                ))
            },
            false,
        );
    }

    pub(crate) fn apply_kernel_table_symbols(
        &mut self,
        table: crate::services::background::KernelSymbolTable,
        symbols: &[(u64, String)],
    ) -> usize {
        if symbols.is_empty() {
            return 0;
        }
        let Some(def) = self.data.table_mut(table.table_key()) else {
            return 0;
        };
        let symbol_col = table.symbol_column();
        let mut resolved = 0usize;
        for row in &mut def.rows {
            let Some((_, name)) = symbols
                .iter()
                .find(|(address, _)| table.row_matches_address(row, *address))
            else {
                continue;
            };
            if row.len() <= symbol_col {
                row.resize(symbol_col + 1, String::new());
            }
            row[symbol_col] = name.clone();
            resolved += 1;
        }
        resolved
    }

    pub(crate) fn apply_driver_dispatch_symbols(
        &mut self,
        window_id: u64,
        symbols: &[(u64, String)],
    ) -> usize {
        if symbols.is_empty() {
            return 0;
        }
        let mut resolved = 0usize;
        if let Some(window) = self.windows.get_mut(&window_id)
            && let crate::ui::windows::WindowKind::DrvInfo(info) = &mut window.kind
        {
            for row in &mut info.dispatch {
                let Some(address) = row
                    .get(1)
                    .and_then(|value| crate::domain::common::parse_hex_u64(value.trim()))
                else {
                    continue;
                };
                let Some((_, name)) = symbols.iter().find(|(addr, _)| *addr == address) else {
                    continue;
                };
                if row.len() < 4 {
                    row.resize(4, "-".to_owned());
                }
                row[3] = name.clone();
                resolved += 1;
            }
        }
        resolved
    }

    fn symbol_load_toast(
        &mut self,
        label: &str,
        result: &crate::services::background::SymbolLoadResult,
        resolved: usize,
    ) {
        if resolved > 0 {
            log::info!("Loaded {resolved} symbols for {label}");
            self.notify_toast(Some(ToastMessage::info(
                t!("memrw_symbols_loaded", count = resolved).to_string(),
            )));
        } else {
            let error = result
                .errors
                .first()
                .cloned()
                .unwrap_or_else(|| t!("memrw_no_symbols").to_string());
            log::error!("Failed to load symbols for {label}: {error}");
            self.notify_toast(Some(ToastMessage::error(
                t!("memrw_symbols_failed", error = error.as_str()).to_string(),
            )));
        }
    }

    pub(crate) fn finish_kernel_table_symbols(
        &mut self,
        table: crate::services::background::KernelSymbolTable,
        result: crate::services::background::SymbolLoadResult,
    ) {
        let resolved = self.apply_kernel_table_symbols(table, &result.symbols);
        let label = format!("kernel table {}", table.table_key());
        self.symbol_load_toast(&label, &result, resolved);
    }

    pub(crate) fn finish_driver_dispatch_symbols(
        &mut self,
        window_id: u64,
        result: crate::services::background::SymbolLoadResult,
    ) {
        let resolved = self.apply_driver_dispatch_symbols(window_id, &result.symbols);
        self.symbol_load_toast("driver dispatch table", &result, resolved);
    }

    pub(crate) fn submit_hosts_read_job(&mut self, label: String, path: String) {
        use crate::services::background::OneShot;
        let wake = self.background_wake();
        self.k_hosts_loading_label = Some(label.clone());
        self.k_hosts_read_job = Some(OneShot::spawn_wake_optional(
            move || {
                let result = std::fs::read_to_string(&path)
                    .map_err(|error| crate::application::error::AppError::io(
                        "read hosts file",
                        error,
                    ));
                (label, result)
            },
            wake,
        ));
    }

    pub(crate) fn submit_hosts_write_job(
        &mut self,
        path: String,
        content: String,
        backup_name: Option<String>,
    ) {
        use crate::application::error::AppError;
        use crate::application::hosts::HostsFileOutcome;
        use crate::services::background::OneShot;
        let wake = self.background_wake();
        let path = std::path::PathBuf::from(path);
        self.k_hosts_write_job = Some(OneShot::spawn_wake_optional(
            move || match backup_name {
                Some(name) => crate::services::atomic_file::atomic_write(
                    &path,
                    content.as_bytes(),
                )
                .map(|()| HostsFileOutcome::BackedUp {
                    name,
                    path: path.clone(),
                })
                .map_err(|error| AppError::io("backup hosts file", error)),
                None => crate::services::atomic_file::atomic_write(
                    &path,
                    content.as_bytes(),
                )
                .map(|()| HostsFileOutcome::Saved(path.clone()))
                .map_err(|error| AppError::io("write hosts file", error)),
            },
            wake,
        ));
    }

    pub(crate) fn submit_hosts_delete_job(&mut self, path: String, name: String) {
        use crate::application::error::AppError;
        use crate::application::hosts::HostsFileOutcome;
        use crate::services::background::OneShot;
        let wake = self.background_wake();
        let path = std::path::PathBuf::from(path);
        self.k_hosts_write_job = Some(OneShot::spawn_wake_optional(
            move || match std::fs::remove_file(&path) {
                Ok(()) => Ok(HostsFileOutcome::Deleted { name, path }),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    Ok(HostsFileOutcome::Deleted { name, path })
                }
                Err(error) => Err(AppError::io("delete hosts backup", error)),
            },
            wake,
        ));
    }

    pub(crate) fn background_wake(&self) -> Option<Wake> {
        self.wake_callback.clone().or_else(|| {
            self.waker
                .clone()
                .map(|waker| std::sync::Arc::new(move || waker.wake()) as Wake)
        })
    }

    pub(crate) fn submit_cancellable_data_job<
        E: Into<crate::application::error::AppError> + Send + 'static,
    >(
        &mut self,
        key: crate::services::background::DataJobKey,
        task: impl FnOnce(
            crate::services::background::CancelToken,
        ) -> Result<crate::services::background::DataJobValue, E>
        + Send
        + 'static,
        replace: bool,
    ) {
        let wake = self.background_wake();
        let invocation = self.current_invocation();
        self.data_job_sources.insert(key, invocation);
        self.data_jobs.submit_cancellable(
            key,
            move |cancel| task(cancel).map_err(Into::into),
            wake,
            replace,
        );
    }

    pub(crate) fn submit_cancellable_data_job_with_correlation<
        E: Into<crate::application::error::AppError> + Send + 'static,
    >(
        &mut self,
        key: crate::services::background::DataJobKey,
        correlation_id: u64,
        task: impl FnOnce(
            crate::services::background::CancelToken,
        ) -> Result<crate::services::background::DataJobValue, E>
        + Send
        + 'static,
        replace: bool,
    ) {
        let wake = self.background_wake();
        let invocation = self.current_invocation();
        self.data_job_sources.insert(key, invocation);
        self.data_jobs.submit_cancellable_correlated(
            key,
            correlation_id,
            move |cancel| task(cancel).map_err(Into::into),
            wake,
            replace,
        );
    }

    pub(crate) fn submit_data_job<E: Into<crate::application::error::AppError> + Send + 'static>(
        &mut self,
        key: crate::services::background::DataJobKey,
        task: impl FnOnce() -> Result<crate::services::background::DataJobValue, E> + Send + 'static,
        replace: bool,
    ) {
        let wake = self.background_wake();
        let invocation = self.current_invocation();
        self.data_job_sources.insert(key, invocation);
        self.data_jobs
            .submit(key, move || task().map_err(Into::into), wake, replace);
    }

    pub(crate) fn refresh_log_table(&mut self, index: usize) {
        use crate::services::background::{DataJobKey, DataJobValue};
        self.submit_data_job(
            DataJobKey::LogRows(index),
            move || crate::services::log_data::collect_log(index).map(DataJobValue::LogRows),
            true,
        );
    }

    pub fn ensure_process_scope(&mut self, pid: u32, scope: ProcessDetailsScope) {
        let loaded = self
            .proc_details
            .get(&pid)
            .is_some_and(|details| details.has_loaded_scope(scope));
        if !loaded {
            self.submit_process_scope(pid, scope, false);
        }
    }

    pub fn refresh_process_details(&mut self, pid: u32) {
        self.run_process_details_request(pid, ProcessDetailsScope::ALL);
    }

    /// 最小刷新：只刷新 `scope` 对应的数据组。
    pub fn refresh_process_scope(&mut self, pid: u32, scope: ProcessDetailsScope) {
        self.run_process_details_request(pid, scope);
    }

    fn run_process_details_request(&mut self, pid: u32, scope: ProcessDetailsScope) {
        let request = crate::application::process::ProcessDetailsRequest::new(pid, scope)
            .with_origin(crate::application::operation::UiOrigin {
                page: "process_properties",
                entry: "refresh",
            });
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_process_details_operation(
        &mut self,
        pid: u32,
        scope: ProcessDetailsScope,
        correlation_id: u64,
    ) {
        self.submit_process_scope_with_correlation(pid, scope, correlation_id, true);
    }

    fn submit_process_scope(&mut self, pid: u32, scope: ProcessDetailsScope, replace: bool) {
        let key = crate::services::background::DataJobKey::ProcessDetails(pid, scope);
        if !replace && self.data_jobs.is_pending(&key) {
            return;
        }
        let correlation_id = crate::application::operation::next_correlation_id();
        self.submit_process_scope_with_correlation(pid, scope, correlation_id, replace);
    }

    fn submit_process_scope_with_correlation(
        &mut self,
        pid: u32,
        scope: ProcessDetailsScope,
        correlation_id: u64,
        replace: bool,
    ) {
        let key = crate::services::background::DataJobKey::ProcessDetails(pid, scope);
        if !replace && self.data_jobs.is_pending(&key) {
            return;
        }
        self.process_details_correlation
            .insert((pid, scope), correlation_id);
        log::debug!("Starting background process query");
        self.submit_cancellable_data_job_with_correlation(
            key,
            correlation_id,
            move |cancel| {
                query_process_details_scoped_cancellable(pid, scope, &cancel)
                    .map(crate::services::background::DataJobValue::ProcessDetails)
            },
            replace,
        );
    }

    pub(crate) fn refresh_process_list_operation(
        &mut self,
        correlation_id: u64,
    ) -> Result<(), crate::application::error::AppError> {
        self.invalidate_process_signature_auto();
        self.pending_process_refresh_correlation = Some(correlation_id);
        if let Some(service) = &self.proc_service {
            service.refresh_with_correlation(correlation_id);
        } else {
            // 首帧 ui 可能早于首次 update 启动采集服务；先登记期望 id，由 update 启动后补发。
            self.deferred_process_refresh = true;
            log::debug!("process service not started; refresh queued: id={correlation_id}");
        }
        Ok(())
    }

    pub(crate) fn spawn_background_file_job<E>(
        &mut self,
        kind: BackgroundFileKind,
        task: impl FnOnce() -> Result<String, E> + Send + 'static,
    ) where
        E: Into<crate::application::error::AppError> + Send + 'static,
    {
        let wake = self.background_wake();
        self.background_file_job = Some(BackgroundFileJob {
            job: crate::services::background::OneShot::spawn_wake_optional(
                move || task().map_err(Into::into),
                wake,
            ),
            kind,
            window: self.current_invocation_window(),
        });
    }

    /// 在独立线程执行文件类任务；DLL 注入可能被目标 DllMain 长时间阻塞，不能占用共享线程池。
    pub(crate) fn spawn_dedicated_background_file_job<E>(
        &mut self,
        kind: BackgroundFileKind,
        task: impl FnOnce() -> Result<String, E> + Send + 'static,
    ) where
        E: Into<crate::application::error::AppError> + Send + 'static,
    {
        let wake = self.background_wake();
        self.background_file_job = Some(BackgroundFileJob {
            job: crate::services::background::OneShot::spawn_dedicated_with_wake(
                "opensysview-dll-inject",
                move || task().map_err(Into::into),
                wake,
            ),
            kind,
            window: self.current_invocation_window(),
        });
    }

    pub(super) fn poll_background_file_job(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(mut pending) = self.background_file_job.take() else {
            return;
        };
        let previous_toast_window = self.current_toast_window;
        self.current_toast_window = self.live_toast_window(pending.window);
        match pending.job.poll() {
            OneShotPoll::Pending => self.background_file_job = Some(pending),
            OneShotPoll::Ready(Ok(result)) => match pending.kind {
                BackgroundFileKind::Export => {
                    log::info!("File exported");
                    if self.page == 4 {
                        self.collect_saved_path = Some(result.clone());
                        self.collect_history =
                            std::sync::Arc::new(crate::services::system::scan_report_history());
                    }
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {result}", t!("exported")))));
                }
                BackgroundFileKind::Dump => {
                    log::info!("Created dump");
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {result}",
                        t!("dump_created")
                    ))));
                }
                BackgroundFileKind::Inject => {
                    let message = format!("{}: {result}", t!("inject_dll_success"));
                    log::info!("{message}");
                    self.notify_toast(Some(ToastMessage::info(message)));
                }
                BackgroundFileKind::ModifyIcon => {
                    log::info!("Replaced icon group");
                    self.notify_toast(Some(ToastMessage::info(t!("done").to_string())));
                    self.request_scan();
                }
            },
            OneShotPoll::Ready(Err(error)) => {
                let (log_message, title) = match pending.kind {
                    BackgroundFileKind::Export => {
                        ("File operation failed", t!("export_failed").to_string())
                    }
                    BackgroundFileKind::Dump => (
                        "Failed to create dump",
                        t!("failed_to_create_dump").to_string(),
                    ),
                    BackgroundFileKind::Inject => {
                        ("DLL injection failed", t!("inject_dll_failed").to_string())
                    }
                    BackgroundFileKind::ModifyIcon => {
                        ("Failed to replace PE icon", t!("export_failed").to_string())
                    }
                };
                if matches!(
                    error,
                    crate::application::error::AppError::Background(
                        crate::application::error::BackgroundError::Cancelled
                    )
                ) {
                    log::debug!("{log_message}: cancelled");
                } else {
                    let detail = crate::application::presenter::format_message(
                        &crate::application::presenter::present_error(&error),
                    );
                    let message = format!("{title}: {detail}");
                    log::error!("{message}");
                    self.notify_toast(Some(ToastMessage::error(message)));
                }
            }
            OneShotPoll::Failed => {
                log::error!("Background file task failed");
                self.notify_toast(Some(ToastMessage::error(t!("export_failed").to_string())));
            }
        }
        self.current_toast_window = previous_toast_window;
    }

    pub(super) fn poll_signature_verify_job(&mut self) {
        use crate::services::background::OneShotPoll;
        let Some(mut job) = self.signature_verify_job.take() else {
            return;
        };
        let previous_toast_window = self.current_toast_window;
        self.current_toast_window = self.live_toast_window(self.signature_verify_window);
        match job.poll() {
            OneShotPoll::Pending => self.signature_verify_job = Some(job),
            OneShotPoll::Ready(results) => {
                let progress = self.signature_verify_progress.take();
                let cancelled = progress
                    .as_ref()
                    .is_some_and(|progress| progress.snapshot().cancelled);
                let snapshot_total = progress
                    .as_ref()
                    .map(|progress| progress.snapshot().total)
                    .unwrap_or(results.len());
                let single_path = self.signature_verify_single.take();
                if let Some(context) = self.signature_verify_context.take() {
                    match context {
                        SignatureVerifyContext::Modules { pid } => {
                            self.store_module_signature_results(pid, &results);
                        }
                        SignatureVerifyContext::Processes { targets } => {
                            self.store_process_signature_results(&targets, &results);
                        }
                    }
                }
                if let Some(path) = single_path {
                    let normalized = signature::normalize_signature_path(&path);
                    if let Some(item) = results
                        .into_iter()
                        .find(|item| signature::normalize_signature_path(&item.path) == normalized)
                    {
                        let label = tr(signature::SignatureStatus::label_zh(item.result.status))
                            .into_owned();
                        let detail = item
                            .result
                            .signer
                            .or(item.result.error)
                            .unwrap_or_else(|| label.to_owned());
                        let message = format!("{}: {label} · {detail}", t!("verify_signature"));
                        self.notify_toast(Some(if item.result.status == signature::SignatureStatus::Valid {
                                ToastMessage::info(message)
                            } else {
                                ToastMessage::error(message)
                            }));
                    } else if cancelled {
                        self.notify_toast(Some(ToastMessage::warn(format!(
                            "{}: {}",
                            t!("verify_signature"),
                            t!("cancel")
                        ))));
                    }
                } else if cancelled {
                    self.notify_toast(Some(ToastMessage::warn(format!(
                        "{}: {}/{}",
                        t!("signature_verification_cancelled"),
                        results.len(),
                        snapshot_total
                    ))));
                } else {
                    let count = results.len();
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {count}",
                        t!("signature_verification_complete")
                    ))));
                }
            }
            OneShotPoll::Failed => {
                self.signature_verify_progress = None;
                self.signature_verify_context = None;
                self.signature_verify_single = None;
                self.notify_toast(Some(ToastMessage::error(
                    "signature verification failed".to_owned(),
                )));
            }
        }
        self.current_toast_window = previous_toast_window;
    }

    pub(crate) fn submit_signature_verification_job(
        &mut self,
        pid: u32,
        paths: Vec<String>,
        single: bool,
    ) {
        self.spawn_signature_verification_job(
            paths,
            single,
            SignatureVerifyContext::Modules { pid },
        );
    }

    pub(crate) fn submit_process_signature_verification_job(
        &mut self,
        targets: Vec<crate::domain::process::ProcessSignatureTarget>,
        single: bool,
    ) {
        for target in &targets {
            self.process_signature_overrides.remove(&target.pid);
        }
        crate::domain::process::apply_signatures(
            &mut self.processes,
            &self.process_signature_overrides,
        );
        self.processes_revision = self.processes_revision.wrapping_add(1);
        let paths = targets.iter().map(|target| target.path.clone()).collect();
        self.spawn_signature_verification_job(
            paths,
            single,
            SignatureVerifyContext::Processes { targets },
        );
    }

    fn spawn_signature_verification_job(
        &mut self,
        paths: Vec<String>,
        single: bool,
        context: SignatureVerifyContext,
    ) {
        let wake = self.background_wake();
        self.signature_verify_window = self.current_invocation_window();
        self.signature_verify_single = if single { paths.first().cloned() } else { None };
        let progress = std::sync::Arc::new(
            crate::services::signature::SignatureBatchProgress::new(paths.len()),
        );
        let task_progress = std::sync::Arc::clone(&progress);
        self.signature_verify_progress = Some(progress);
        self.signature_verify_job = Some(
            crate::services::background::OneShot::spawn_cancellable_with_wake(
                move |cancel| {
                    crate::services::signature::verify_signatures(
                        &paths,
                        Some(&task_progress),
                        Some(&cancel),
                    )
                },
                wake,
            ),
        );
        self.signature_verify_context = Some(context);
    }

    fn store_process_signature_results(
        &mut self,
        targets: &[crate::domain::process::ProcessSignatureTarget],
        results: &[signature::SignatureBatchItem],
    ) {
        let by_path: HashMap<String, &signature::SignatureResult> = results
            .iter()
            .map(|item| {
                (
                    signature::normalize_signature_path(&item.path),
                    &item.result,
                )
            })
            .collect();
        for target in targets {
            let normalized = signature::normalize_signature_path(&target.path);
            let current = crate::domain::process::find_process_by_pid(&self.processes, target.pid)
                .is_some_and(|node| {
                    node.create_time == target.create_time
                        && signature::normalize_signature_path(&node.path) == normalized
                });
            if !current {
                continue;
            }
            if let Some(result) = by_path.get(&normalized) {
                self.process_signature_overrides
                    .insert(target.pid, (target.create_time, (*result).clone()));
            }
        }
        crate::domain::process::apply_signatures(
            &mut self.processes,
            &self.process_signature_overrides,
        );
        self.processes_revision = self.processes_revision.wrapping_add(1);
    }

    pub(super) fn poll_data_jobs(&mut self) {
        use crate::services::background::{
            DataJobKey, DataJobValue, MemSymbolOutcome, SymbolLoadResult,
        };
        let previous_toast_window = self.current_toast_window;
        for (key, correlation_id, result) in self.data_jobs.poll() {
            let invocation = self.data_job_sources.remove(&key).unwrap_or_else(|| {
                crate::application::operation::Invocation::Passive(
                    crate::application::operation::PassiveOrigin::DataJob {
                        key: format!("{key:?}"),
                    },
                )
            });
            // 窗口任务的结果提示回到发起窗口；窗口已关闭时自动回退到主窗口。
            self.current_toast_window = self.data_job_toast_window(&key, &invocation);
            let stale_process_details = matches!(
                (&key, &result),
                (DataJobKey::ProcessDetails(pid, scope), Err(_))
                    if {
                        let expected = self
                            .process_details_correlation
                            .get(&(*pid, *scope))
                            .copied();
                        !crate::application::process::accepts_process_details_result(
                            expected,
                            correlation_id,
                        )
                    }
            );
            if !stale_process_details && let Err(error) = &result {
                self.handle_app_error_ref(error, &invocation);
            }
            match (key, result) {
                (
                    DataJobKey::ProcessDetails(pid, scope),
                    Ok(DataJobValue::ProcessDetails(mut details)),
                ) => {
                    let expected = self.process_details_correlation.get(&(pid, scope)).copied();
                    if !crate::application::process::accepts_process_details_result(
                        expected,
                        correlation_id,
                    ) {
                        log::debug!(
                            "drop stale process details result: id={correlation_id} expected={expected:?}"
                        );
                        continue;
                    }
                    self.process_details_correlation.remove(&(pid, scope));
                    if details.cancelled {
                        log::debug!("discard cancelled process details result: scope={scope:?}");
                        continue;
                    }
                    if let Some(mut old) = self.proc_details.remove(&pid) {
                        crate::ui::windows::process_properties::carry_over_process_symbols(
                            &old,
                            &mut details,
                        );
                        if scope.contains(ProcessDetailsScope::KCB) {
                            details.kcb_symbols_auto_attempted = old.kcb_symbols_auto_attempted;
                        }
                        old.merge_scoped(details, scope);
                        self.proc_details.insert(pid, old);
                    } else {
                        details.loaded_scopes |= scope;
                        if scope.contains(ProcessDetailsScope::NETWORK) {
                            details.observe_network(Instant::now());
                        }
                        self.proc_details.insert(pid, details);
                    }
                    if scope.contains(ProcessDetailsScope::NETWORK) {
                        let path = self
                            .proc_details
                            .get(&pid)
                            .map(|details| details.path.clone())
                            .unwrap_or_default();
                        self.ensure_network_icon(pid, &path);
                    }
                    if scope.contains(ProcessDetailsScope::MODULES) {
                        let live_paths: HashSet<String> = self
                            .proc_details
                            .get(&pid)
                            .map(|details| {
                                details
                                    .modules
                                    .rows
                                    .iter()
                                    .filter_map(|row| {
                                        row.get(crate::domain::process_details::MODULE_COL_PATH)
                                    })
                                    .map(|path| signature::normalize_signature_path(path))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let before = self.module_signature_overrides.len();
                        self.module_signature_overrides
                            .retain(|(override_pid, path), _| {
                                *override_pid != pid || live_paths.contains(path)
                            });
                        if self.module_signature_overrides.len() != before {
                            self.module_signature_overrides_revision =
                                self.module_signature_overrides_revision.wrapping_add(1);
                        }
                        self.invalidate_module_signature_auto(pid);
                    }
                    self.filtered_prop_tables
                        .retain(|(cache_pid, _), _| *cache_pid != pid);
                }
                (DataJobKey::ProcessDetails(pid, scope), Err(error)) => {
                    let expected = self.process_details_correlation.get(&(pid, scope)).copied();
                    if !crate::application::process::accepts_process_details_result(
                        expected,
                        correlation_id,
                    ) {
                        log::debug!(
                            "drop stale process details error: id={correlation_id} expected={expected:?}"
                        );
                        continue;
                    }
                    self.process_details_correlation.remove(&(pid, scope));
                    log::warn!("无法读取进程属性：{error}；保留已有数据");
                    if !self.proc_details.contains_key(&pid) {
                        let mut details = ProcessDetails::empty(pid);
                        if scope == ProcessDetailsScope::ALL {
                            details.handles = std::sync::Arc::new(
                                crate::domain::process_details::handles_table(),
                            );
                            details.handles_loaded = true;
                            details.memory =
                                std::sync::Arc::new(crate::domain::process_details::memory_table());
                            details.memory_loaded = true;
                            details.memscan = std::sync::Arc::new(
                                crate::domain::process_details::memscan_table(),
                            );
                            details.memscan_loaded = true;
                        }
                        self.proc_details.insert(pid, details);
                    }
                }
                (
                    DataJobKey::ProcessMemory(pid),
                    Ok(DataJobValue::ProcessMemory(table, records)),
                ) => {
                    if let Some(details) = self.proc_details.get_mut(&pid) {
                        details.memory = std::sync::Arc::new(table);
                        details.memory_records = records;
                        details.memory_loaded = true;
                    }
                }
                (DataJobKey::ProcessMemory(pid), Err(error)) => {
                    log::warn!("无法读取进程内存：{error}；内存列表将显示为空");
                    if let Some(details) = self.proc_details.get_mut(&pid) {
                        details.memory_loaded = true;
                    }
                }
                (
                    DataJobKey::ProcessHandles(pid),
                    Ok(DataJobValue::ProcessHandles(table, records)),
                ) => {
                    if let Some(details) = self.proc_details.get_mut(&pid) {
                        details.handles = std::sync::Arc::new(table);
                        details.handle_records = records;
                        details.handles_loaded = true;
                    }
                }
                (DataJobKey::ProcessHandles(pid), Err(error)) => {
                    log::warn!("无法枚举进程句柄：{error}；句柄列表将显示为空");
                    if let Some(details) = self.proc_details.get_mut(&pid) {
                        details.handles_loaded = true;
                    }
                }
                (DataJobKey::MemScan(pid), Ok(DataJobValue::MemScan(table, records))) => {
                    if let Some(details) = self.proc_details.get_mut(&pid) {
                        details.memscan = std::sync::Arc::new(table);
                        details.memscan_records = records;
                        details.memscan_loaded = true;
                    }
                }
                (DataJobKey::MemScan(pid), Err(error)) => {
                    log::warn!("无法扫描进程模块内存：{error}；保留已有数据");
                    if let Some(details) = self.proc_details.get_mut(&pid) {
                        details.memscan_loaded = true;
                    }
                }
                (
                    DataJobKey::ProcessNetwork(pid),
                    Ok(DataJobValue::ProcessNetwork(table, records)),
                ) => {
                    let mut icon_path = String::new();
                    if let Some(details) = self.proc_details.get_mut(&pid) {
                        icon_path = if !details.path.is_empty() && details.path != "-" {
                            details.path.clone()
                        } else {
                            records
                                .first()
                                .map(|record| record.path.clone())
                                .unwrap_or_default()
                        };
                        details.apply_network(table, records, Instant::now());
                    }
                    self.ensure_network_icon(pid, &icon_path);
                }
                (DataJobKey::ProcessNetwork(_), Err(error)) => {
                    log::warn!("Network query failed: {error}");
                }
                (
                    DataJobKey::ProcessKcbSymbols(pid),
                    Ok(DataJobValue::ProcessKcbSymbols(result)),
                ) => {
                    self.finish_process_kcb_symbols(pid, result);
                }
                (DataJobKey::ProcessKcbSymbols(pid), Err(error)) => {
                    log::error!("Failed to load callback symbols: {error}");
                    self.finish_process_kcb_symbols(
                        pid,
                        SymbolLoadResult {
                            errors: vec![error.to_string()],
                            ..Default::default()
                        },
                    );
                }
                (
                    DataJobKey::ThreadStackSymbols(pid, tid),
                    Ok(DataJobValue::ThreadStackSymbols(result)),
                ) => {
                    self.finish_thread_stack_symbols(pid, tid, result);
                }
                (DataJobKey::ThreadStackSymbols(pid, tid), Err(error)) => {
                    log::error!("Failed to load stack frame symbols: {error}");
                    self.finish_thread_stack_symbols(
                        pid,
                        tid,
                        SymbolLoadResult {
                            errors: vec![error.to_string()],
                            ..Default::default()
                        },
                    );
                }
                (
                    DataJobKey::MemRwSymbols { pid, addr },
                    Ok(DataJobValue::MemRwSymbols(outcome)),
                ) => {
                    self.finish_memrw_symbols(pid, addr, outcome);
                }
                (DataJobKey::MemRwSymbols { pid, addr }, Err(error)) => {
                    log::error!("Failed to load symbols: {error}");
                    self.finish_memrw_symbols(
                        pid,
                        addr,
                        MemSymbolOutcome::Failed(error.to_string()),
                    );
                }
                (DataJobKey::LogRows(index), Ok(DataJobValue::LogRows(rows))) => {
                    let key = crate::services::log_data::LOG_KEYS
                        .get(index)
                        .copied()
                        .unwrap_or("logBsod");
                    if let Some(def) = self.data.table_mut(key) {
                        def.rows = rows;
                    }
                }
                (DataJobKey::LogRows(index), Err(error)) => {
                    let key = crate::services::log_data::LOG_KEYS
                        .get(index)
                        .copied()
                        .unwrap_or("logBsod");
                    log::warn!("日志加载失败（{key}）：{error}；列表将显示为空");
                }
                (DataJobKey::KernelSystemInfo, Ok(DataJobValue::KernelSystemInfo(rows))) => {
                    if let Some(def) = self.data.table_mut("kernelInfo") {
                        def.rows = rows
                            .into_iter()
                            .map(|(key, value)| vec![key, value])
                            .collect();
                    }
                }
                (DataJobKey::KernelSystemInfo, Err(error)) => {
                    log::warn!(
                        "Kernel system info refresh failed: {error}；系统信息列表将显示为空"
                    );
                }
                (DataJobKey::KernelHardwareInfo, Ok(DataJobValue::KernelHardwareInfo(text))) => {
                    self.k_hardware_text = text;
                    self.k_hardware_loading = false;
                    self.k_hardware_loaded = true;
                }
                (DataJobKey::KernelHardwareInfo, Err(error)) => {
                    log::warn!("Hardware info collection failed: {error}；保留已有数据");
                    self.k_hardware_loading = false;
                }
                (DataJobKey::KernelDrivers, Ok(DataJobValue::KernelDrivers(list))) => {
                    if let Some(def) = self.data.table_mut("drivers") {
                        def.rows = list.rows;
                        let mut classes = serde_json::Map::new();
                        for (index, class) in list.row_classes.into_iter().enumerate() {
                            if let Some(class) = class {
                                classes.insert(
                                    index.to_string(),
                                    serde_json::Value::String(class.to_owned()),
                                );
                            }
                        }
                        def.row_class =
                            (!classes.is_empty()).then_some(serde_json::Value::Object(classes));
                    }
                }
                (DataJobKey::KernelDrivers, Err(error)) => {
                    log::warn!("无法读取驱动列表：{error}");
                }
                (
                    DataJobKey::KernelUnloadedDrivers,
                    Ok(DataJobValue::KernelUnloadedDrivers(list)),
                ) => {
                    if let Some(def) = self.data.table_mut("unloadedDrivers") {
                        def.rows = list.rows;
                        let mut classes = serde_json::Map::new();
                        for (index, class) in list.row_classes.into_iter().enumerate() {
                            if let Some(class) = class {
                                classes.insert(
                                    index.to_string(),
                                    serde_json::Value::String(class.to_owned()),
                                );
                            }
                        }
                        def.row_class =
                            (!classes.is_empty()).then_some(serde_json::Value::Object(classes));
                    }
                }
                (DataJobKey::KernelUnloadedDrivers, Err(error)) => {
                    log::warn!("get_unloaded_drivers failed: {error}");
                    if matches!(
                        error,
                        crate::application::error::AppError::Kernel(
                            crate::application::error::KernelError::Unsupported
                        )
                    ) {
                        self.notify_toast(Some(ToastMessage::warn(format!(
                            "{}: {}",
                            t!("unloaded_drivers"),
                            t!("ntstatus_desc_not_supported")
                        ))));
                    }
                }
                (DataJobKey::KernelTable(table), Ok(DataJobValue::KernelTableRows(rows))) => {
                    let hotkey_paths = (table
                        == crate::windows::kernel::driver_control::KernelTable::Hotkeys)
                        .then(|| {
                            rows.iter()
                                .map(|row| row.get(4).cloned().unwrap_or_default())
                                .collect::<Vec<_>>()
                        });
                    if let Some(def) = self.data.table_mut(table.table_key()) {
                        def.tree_nodes = None;
                        def.row_class = kernel_table_row_classes(&rows);
                        def.rows = rows;
                    }
                    if let Some(paths) = hotkey_paths {
                        self.assign_row_file_icons(
                            "hotkeys",
                            "hotkey",
                            &paths,
                            &[],
                            "icons/procs/app.png",
                        );
                    }
                    if let Some(symbol_table) = kernel_symbol_table_for_table_key(table.table_key())
                    {
                        self.schedule_kernel_table_weak_symbols(symbol_table);
                    }
                }
                (DataJobKey::KernelTable(table), Err(error)) => {
                    log::warn!("get_kernel_table({}) failed: {error}", table.label());
                    if matches!(
                        error,
                        crate::application::error::AppError::Kernel(
                            crate::application::error::KernelError::Unsupported
                        )
                    ) {
                        self.notify_toast(Some(ToastMessage::warn(format!(
                            "{}: {}",
                            table.label(),
                            t!("ntstatus_desc_not_supported")
                        ))));
                    }
                }
                (
                    DataJobKey::MonitorTable(table, start),
                    Ok(DataJobValue::KernelTableRows(mut rows)),
                ) => {
                    let table_key = table.table_key();
                    let column_count = self
                        .data
                        .tables
                        .get(table_key)
                        .map(|def| def.cols.len())
                        .unwrap_or(0);
                    let timestamp = crate::windows::kernel::etw_monitor::current_time_text();
                    crate::windows::kernel::etw_monitor::ensure_monitor_timestamps(
                        table_key,
                        column_count,
                        &mut rows,
                        &timestamp,
                    );
                    if let Some(def) = self.data.table_mut(table_key) {
                        def.tree_nodes = None;
                        def.rows = rows;
                    }
                    if start
                        && let Some(index) =
                            crate::ui::pages::kernel_monitor::monitor_index_for_table_key(
                                table.table_key(),
                            )
                    {
                        self.k_mon_running[index] = true;
                    }
                }
                (DataJobKey::MonitorTable(table, start), Err(error)) => {
                    log::warn!(
                        "DriverControl::get_kernel_table({}) 失败：{error}；监控列表将显示为空",
                        table.label()
                    );
                    if let Some(index) =
                        crate::ui::pages::kernel_monitor::monitor_index_for_table_key(
                            table.table_key(),
                        )
                    {
                        if start {
                            self.k_mon_running[index] = false;
                        }
                        let prefix = match index {
                            0 => t!("etw_monitor").to_string(),
                            1 => t!("callback_monitor").to_string(),
                            _ => t!("system_intercept").to_string(),
                        };
                        self.notify_toast(Some(ToastMessage::error(format!("{prefix}: {error}"))));
                    }
                }
                (DataJobKey::DriverDevices(window_id), Ok(DataJobValue::DriverInfoRows(rows))) => {
                    self.finish_driver_info_job(window_id, 0, Ok(rows));
                }
                (DataJobKey::DriverDevices(window_id), Err(error)) => {
                    self.finish_driver_info_job(window_id, 0, Err(error));
                }
                (
                    DataJobKey::DriverIoDispatch(window_id),
                    Ok(DataJobValue::DriverInfoRows(rows)),
                ) => {
                    self.finish_driver_info_job(window_id, 1, Ok(rows));
                }
                (DataJobKey::DriverIoDispatch(window_id), Err(error)) => {
                    self.finish_driver_info_job(window_id, 1, Err(error));
                }
                (DataJobKey::MinifilterOps(window_id), Ok(DataJobValue::MinifilterOpsRows(rows))) => {
                    self.finish_minifilter_ops_job(window_id, Ok(rows));
                }
                (DataJobKey::MinifilterOps(window_id), Err(error)) => {
                    self.finish_minifilter_ops_job(window_id, Err(error));
                }
                (
                    DataJobKey::DriverDispatch(window_id, enabled),
                    Ok(DataJobValue::DriverActionDone(message)),
                ) => {
                    log::info!(
                        "{}完成",
                        if enabled {
                            "启用派遣函数"
                        } else {
                            "禁用派遣函数"
                        }
                    );
                    self.notify_toast(Some(ToastMessage::info(message)));
                    self.pending_driver_info_refresh = Some((window_id, true));
                }
                (DataJobKey::DriverDispatch(_, _), Err(error)) => {
                    log::error!("{error}");
                    self.notify_toast(Some(ToastMessage::error(error.to_string())));
                }
                (
                    DataJobKey::DriverDispatchSymbols(window_id),
                    Ok(DataJobValue::DriverDispatchSymbols(result)),
                ) => {
                    self.finish_driver_dispatch_symbols(window_id, result);
                }
                (DataJobKey::DriverDispatchSymbols(window_id), Err(error)) => {
                    self.finish_driver_dispatch_symbols(
                        window_id,
                        SymbolLoadResult {
                            errors: vec![error.to_string()],
                            ..Default::default()
                        },
                    );
                }
                (
                    DataJobKey::NetDispatch(_, enabled),
                    Ok(DataJobValue::NotifyActionDone(message)),
                ) => {
                    log::info!(
                        "{}完成",
                        if enabled {
                            "启用派遣函数"
                        } else {
                            "禁用派遣函数"
                        }
                    );
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(message)));
                }
                (DataJobKey::NetDispatch(_, _), Err(error)) => {
                    log::error!("{error}");
                    self.notify_toast(Some(ToastMessage::error(error.to_string())));
                }
                (DataJobKey::SpiList, Ok(DataJobValue::SpiRows(list))) => {
                    if let Some(def) = self.data.table_mut("spi") {
                        def.rows = list.rows;
                        def.row_class = row_classes_json(&list.row_classes);
                        def.tree_nodes = None;
                    }
                }
                (DataJobKey::SpiList, Err(error)) => {
                    log::warn!("SPI enumeration failed: {error}；SPI 列表将显示为空");
                }
                (DataJobKey::SpiAction(action), Ok(DataJobValue::SpiActionDone(message))) => {
                    log::info!("{}完成", action.label());
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(message)));
                }
                (DataJobKey::SpiAction(action), Err(error)) => {
                    let message = format!("{}: {error}", action.label());
                    log::error!("{message}");
                    self.notify_toast(Some(ToastMessage::error(message)));
                }
                (
                    DataJobKey::NdisProperties(window_id),
                    Ok(DataJobValue::NdisProperties(fields)),
                ) => {
                    if let Some(crate::ui::windows::WindowState {
                        kind: crate::ui::windows::WindowKind::NdisProperties(state),
                        ..
                    }) = self.windows.get_mut(&window_id)
                    {
                        let mut merged = state.base_fields();
                        for (key, value) in fields {
                            if let Some(slot) =
                                merged.iter_mut().find(|(existing, _)| existing == &key)
                            {
                                slot.1 = value;
                            } else {
                                merged.push((key, value));
                            }
                        }
                        state.fields = merged;
                        state.error.clear();
                        state.loaded = true;
                    }
                }
                (DataJobKey::NdisProperties(window_id), Err(error)) => {
                    log::warn!(
                        "DriverControl::get_ndis_properties 失败：{error}；NDIS 属性将显示为空"
                    );
                    if let Some(crate::ui::windows::WindowState {
                        kind: crate::ui::windows::WindowKind::NdisProperties(state),
                        ..
                    }) = self.windows.get_mut(&window_id)
                    {
                        state.fields = state.base_fields();
                        state.error = error.to_string();
                        state.loaded = true;
                    }
                }
                (DataJobKey::WfpFilterDelete(_), Ok(DataJobValue::WfpFilterDeleted)) => {
                    log::info!("Deleted WFP filter");
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(t!("wfp_filter_deleted").to_string())));
                }
                (DataJobKey::WfpFilterDelete(_), Err(error)) => {
                    log::error!("Delete WFP filter failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(error.to_string())));
                }
                (DataJobKey::WfpClearBlocks, Ok(DataJobValue::WfpBlocksCleared(count))) => {
                    log::info!("Cleared WFP network blocks ({count} filters)");
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(format!(
                        "{}: {count}",
                        t!("clear_all_wfp_network_blocks")
                    ))));
                }
                (DataJobKey::WfpClearBlocks, Err(error)) => {
                    log::error!("Clear WFP network blocks failed: {error}");
                    self.notify_toast(Some(ToastMessage::error(error.to_string())));
                }
                (DataJobKey::NotifyAction(action), Ok(DataJobValue::NotifyActionDone(message))) => {
                    log::info!("{}完成", action.label());
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(message)));
                }
                (DataJobKey::NotifyAction(action), Err(error)) => {
                    let message = format!("{}: {error}", action.label());
                    log::error!("{message}");
                    self.notify_toast(Some(ToastMessage::error(message)));
                }
                (DataJobKey::GuiHookAction(_), Ok(DataJobValue::GuiHookActionDone(message))) => {
                    log::info!("移除钩子完成");
                    self.last_refreshed_kernel = None;
                    self.notify_toast(Some(ToastMessage::info(message)));
                }
                (DataJobKey::GuiHookAction(_), Err(error)) => {
                    let message = format!("移除钩子: {error}");
                    log::error!("{message}");
                    self.notify_toast(Some(ToastMessage::error(message)));
                }
                (
                    DataJobKey::KernelTableSymbols(table),
                    Ok(DataJobValue::KernelTableSymbols(result)),
                ) => {
                    self.finish_kernel_table_symbols(table, result);
                }
                (DataJobKey::KernelTableSymbols(table), Err(error)) => {
                    self.finish_kernel_table_symbols(
                        table,
                        SymbolLoadResult {
                            errors: vec![error.to_string()],
                            ..Default::default()
                        },
                    );
                }
                (
                    DataJobKey::KernelTableWeakSymbols(table),
                    Ok(DataJobValue::KernelTableSymbols(result)),
                ) => {
                    let resolved = self.apply_kernel_table_symbols(table, &result.symbols);
                    if resolved > 0 {
                        log::debug!(
                            "Weak-loaded kernel table symbols for {}: {resolved}",
                            table.table_key()
                        );
                    }
                }
                (DataJobKey::KernelTableWeakSymbols(_), Err(error)) => {
                    log::debug!("Weak kernel table symbol load failed: {error}");
                }
                (
                    DataJobKey::DriverDispatchWeakSymbols(window_id),
                    Ok(DataJobValue::KernelTableSymbols(result)),
                ) => {
                    let resolved =
                        self.apply_driver_dispatch_symbols(window_id, &result.symbols);
                    if resolved > 0 {
                        log::debug!(
                            "Weak-loaded driver dispatch symbols: {resolved}"
                        );
                    }
                }
                (DataJobKey::DriverDispatchWeakSymbols(_), Err(error)) => {
                    log::debug!("Weak driver dispatch symbol load failed: {error}");
                }
                (
                    DataJobKey::EtwStackSymbols(window_id, _),
                    Ok(DataJobValue::KernelTableSymbols(result)),
                ) => {
                    self.finish_etw_stack_symbols(window_id, result);
                }
                (DataJobKey::EtwStackSymbols(window_id, _), Err(error)) => {
                    self.finish_etw_stack_symbols(
                        window_id,
                        SymbolLoadResult {
                            errors: vec![error.to_string()],
                            ..Default::default()
                        },
                    );
                }
                (DataJobKey::MemoryLayout, Ok(DataJobValue::MemoryLayout(nodes))) => {
                    let collapsed = self
                        .table_collapsed
                        .entry("table-memLayout".to_owned())
                        .or_default();
                    let legacy_ids = [
                        "memlayout-loaded-images",
                        "memlayout-exact-pool",
                        "memlayout-standard-pool",
                        "memlayout-pool-tags",
                    ];
                    if collapsed.is_empty()
                        || collapsed.iter().any(|id| legacy_ids.contains(&id.as_str()))
                    {
                        collapsed.clear();
                        collapsed.extend(
                            crate::windows::memory::memory::MEMORY_LAYOUT_DEFAULT_COLLAPSED
                                .iter()
                                .map(|id| (*id).to_owned()),
                        );
                    }
                    if let Some(def) = self.data.table_mut("memLayout") {
                        def.tree_nodes = Some(nodes);
                        def.rows.clear();
                    }
                }
                (DataJobKey::MemoryLayout, Err(error)) => {
                    log::warn!("Memory layout query failed: {error}；内存布局将显示为空");
                }
                (DataJobKey::KernelSysThreads, Ok(DataJobValue::KernelSysThreads(rows))) => {
                    if let Some(def) = self.data.table_mut("notifySysThreads") {
                        def.rows = rows;
                    }
                    if let Some(symbol_table) =
                        kernel_symbol_table_for_table_key("notifySysThreads")
                    {
                        self.schedule_kernel_table_weak_symbols(symbol_table);
                    }
                }
                (DataJobKey::KernelSysThreads, Err(error)) => {
                    log::warn!("System threads query failed: {error}；系统线程列表将显示为空");
                }
                (DataJobKey::ObjectTypes, Ok(DataJobValue::ObjectTypes(rows))) => {
                    if let Some(def) = self.data.table_mut("objTypes") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::ObjectTypes, Err(error)) => {
                    log::warn!("Object types query failed: {error}；对象类型列表将显示为空");
                }
                (DataJobKey::ObjectSections, Ok(DataJobValue::ObjectSections(rows))) => {
                    if let Some(def) = self.data.table_mut("objSections") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::ObjectSections, Err(error)) => {
                    log::warn!("Object sections query failed: {error}；对象区列表将显示为空");
                }
                (DataJobKey::GuiWindows, Ok(DataJobValue::GuiWindows(rows))) => {
                    if let Some(def) = self.data.table_mut("guiWindows") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::GuiWindows, Err(error)) => {
                    log::warn!("GUI window enumeration failed: {error}；窗口列表将显示为空");
                }
                (DataJobKey::GuiAtoms, Ok(DataJobValue::GuiAtoms(rows))) => {
                    if let Some(def) = self.data.table_mut("guiAtoms") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::GuiAtoms, Err(error)) => {
                    log::warn!("GUI atom enumeration failed: {error}；原子列表将显示为空");
                }
                (DataJobKey::MemoryStats, Ok(DataJobValue::MemoryStats(rows))) => {
                    if let Some(def) = self.data.table_mut("memStats") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::MemoryStats, Err(error)) => {
                    log::warn!("Memory stats query failed: {error}；内存统计将显示为空");
                }
                (DataJobKey::DefenderAction(action), Ok(DataJobValue::DefenderActionDone)) => {
                    log::info!("{} completed", action.label());
                    match action {
                        crate::windows::security::security::DefenderAction::Realtime(enabled) => {
                            self.notify_toast(Some(ToastMessage::info(
                                t!(if enabled {
                                    "defender_realtime_enabled"
                                } else {
                                    "defender_realtime_disabled"
                                })
                                .to_string(),
                            )));
                            self.last_refreshed_kernel = None;
                        }
                        crate::windows::security::security::DefenderAction::TempDisable => {
                            self.k_defender_temp_disabled = true;
                            self.notify_toast(Some(ToastMessage::info(
                                t!("defender_temporarily_disabled").to_string(),
                            )));
                            self.last_refreshed_kernel = None;
                        }
                        crate::windows::security::security::DefenderAction::TempEnable => {
                            self.k_defender_temp_disabled = false;
                            self.notify_toast(Some(ToastMessage::info(t!("defender_re_enabled").to_string())));
                            self.last_refreshed_kernel = None;
                        }
                        crate::windows::security::security::DefenderAction::PermanentDisable => {
                            self.k_defender_temp_disabled = true;
                            self.k_defender_policy_backup =
                                crate::windows::security::security::defender_policy_backup_exists();
                            self.notify_toast(Some(ToastMessage::info(
                                t!("defender_permanently_disabled").to_string(),
                            )));
                            self.last_refreshed_kernel = None;
                        }
                        crate::windows::security::security::DefenderAction::Restore => {
                            self.k_defender_temp_disabled = false;
                            self.k_defender_policy_backup = false;
                            self.notify_toast(Some(ToastMessage::info(
                                t!("defender_settings_restored").to_string(),
                            )));
                            self.last_refreshed_kernel = None;
                        }
                    }
                }
                (DataJobKey::DefenderAction(action), Err(error)) => {
                    log::error!("{} failed: {error}", action.label());
                    let prefix = match action {
                        crate::windows::security::security::DefenderAction::Realtime(_) => {
                            t!("defender_realtime_change_failed").to_string()
                        }
                        crate::windows::security::security::DefenderAction::TempDisable => {
                            t!("defender_temp_disable_failed").to_string()
                        }
                        crate::windows::security::security::DefenderAction::TempEnable => {
                            t!("defender_temp_enable_failed").to_string()
                        }
                        crate::windows::security::security::DefenderAction::PermanentDisable => {
                            t!("defender_permanent_disable_failed").to_string()
                        }
                        crate::windows::security::security::DefenderAction::Restore => {
                            t!("defender_restore_failed").to_string()
                        }
                    };
                    self.notify_toast(Some(ToastMessage::error(format!("{prefix}: {error}"))));
                    self.k_defender_policy_backup =
                        crate::windows::security::security::defender_policy_backup_exists();
                }
                (DataJobKey::SecurityAv, Ok(DataJobValue::SecurityAv(rows))) => {
                    if let Some(def) = self.data.table_mut("av") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::SecurityAv, Err(error)) => {
                    log::warn!("Antivirus enumeration failed: {error}；杀毒软件列表将显示为空");
                }
                (DataJobKey::SecurityUpdate, Ok(DataJobValue::SecurityUpdate(rows))) => {
                    let start = rows
                        .first()
                        .and_then(|row| row.get(2))
                        .map(String::as_str)
                        .filter(|value| !value.is_empty() && *value != "-")
                        .map(str::to_owned);
                    let end = rows
                        .first()
                        .and_then(|row| row.get(3))
                        .map(String::as_str)
                        .filter(|value| !value.is_empty() && *value != "-")
                        .map(str::to_owned);
                    self.k_update_start = start.unwrap_or_else(|| "-".to_owned());
                    self.k_update_end = end.unwrap_or_else(
                        crate::windows::security::security::default_update_pause_end_local,
                    );
                    if let Some(def) = self.data.table_mut("kupdate") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::SecurityUpdate, Err(error)) => {
                    log::warn!(
                        "Windows Update pause state query failed: {error}；系统更新列表将显示为空"
                    );
                }
                (DataJobKey::SecurityDefender, Ok(DataJobValue::SecurityDefender(rows))) => {
                    if let Some(def) = self.data.table_mut("defender") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::SecurityDefender, Err(error)) => {
                    log::warn!("Defender service query failed: {error}；Defender 列表将显示为空");
                }
                (
                    DataJobKey::SecurityDefenderExcl,
                    Ok(DataJobValue::SecurityDefenderExcl(rows)),
                ) => {
                    if let Some(def) = self.data.table_mut("defenderExcl") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::SecurityDefenderExcl, Err(error)) => {
                    log::warn!(
                        "Defender exclusions query failed: {error}；Defender 排除项列表将显示为空"
                    );
                }
                (DataJobKey::SecurityHyperV, Ok(DataJobValue::SecurityHyperV(data))) => {
                    let crate::windows::security::security::HyperVData {
                        info,
                        hyper,
                        security,
                        processes,
                        summary,
                    } = data;
                    self.k_hv_summary = summary;
                    if let Some(def) = self.data.table_mut("hvInfo") {
                        def.rows.clear();
                        def.tree_nodes = Some(info);
                    }
                    if let Some(def) = self.data.table_mut("hvProc") {
                        def.rows = processes;
                    }
                    if let Some(def) = self.data.table_mut("hvHyper") {
                        def.rows.clear();
                        def.tree_nodes = Some(hyper);
                    }
                    if let Some(def) = self.data.table_mut("hvSec") {
                        def.rows.clear();
                        def.tree_nodes = Some(security);
                    }
                }
                (DataJobKey::SecurityHyperV, Err(error)) => {
                    log::warn!("Hyper-V query failed: {error}；Hyper-V 列表将显示为空");
                }
                (DataJobKey::StartupItems, Ok(DataJobValue::StartupItems(mut nodes))) => {
                    crate::windows::security::startup::merge_disabled_startup(
                        &mut nodes,
                        &self.startup_disabled,
                    );
                    crate::windows::security::startup::apply_group_order(
                        &mut nodes,
                        &mut self.startup_group_order,
                    );
                    if let Some(def) = self.data.table_mut("startupItems") {
                        def.tree_nodes = Some(nodes);
                        def.rows.clear();
                    }
                    self.decorate_tree_icons("startupItems", "startup", 2);
                }
                (DataJobKey::StartupItems, Err(error)) => {
                    log::warn!("Startup items query failed: {error}；启动项列表将显示为空");
                }
                (DataJobKey::ScheduledTasks, Ok(DataJobValue::ScheduledTasks(list))) => {
                    let crate::windows::security::tasks::TaskList {
                        rows,
                        row_classes,
                        icon_paths,
                        use_error_icon,
                    } = list;
                    if let Some(def) = self.data.table_mut("tasks") {
                        def.rows = rows;
                        def.row_class = row_classes_json(&row_classes);
                    }
                    self.assign_row_file_icons(
                        "tasks",
                        "task",
                        &icon_paths,
                        &use_error_icon,
                        "icons/kernel/task.png",
                    );
                }
                (DataJobKey::ScheduledTasks, Err(error)) => {
                    log::warn!(
                        "Task Scheduler enumeration failed: {error}；计划任务列表将显示为空"
                    );
                }
                (DataJobKey::Services, Ok(DataJobValue::Services(list))) => {
                    let crate::windows::security::services::ServiceList {
                        rows,
                        row_classes,
                        icon_paths,
                        use_error_icon,
                    } = list;
                    if let Some(def) = self.data.table_mut("services") {
                        def.rows = rows;
                        def.row_class = row_classes_json(&row_classes);
                    }
                    self.assign_row_file_icons(
                        "services",
                        "service",
                        &icon_paths,
                        &use_error_icon,
                        "icons/procs/services.png",
                    );
                }
                (DataJobKey::Services, Err(error)) => {
                    log::warn!("Service enumeration failed: {error}；服务列表将显示为空");
                }
                (DataJobKey::Hijack, Ok(DataJobValue::Hijack(mut nodes))) => {
                    crate::windows::security::startup::merge_disabled_hijack(
                        &mut nodes,
                        &self.hijack_disabled,
                    );
                    if let Some(def) = self.data.table_mut("hijack") {
                        def.tree_nodes = Some(nodes);
                        def.rows.clear();
                    }
                    self.decorate_tree_icons("hijack", "hijack", 2);
                }
                (DataJobKey::Hijack, Err(error)) => {
                    log::warn!("IFEO hijack enumeration failed: {error}；镜像劫持列表将显示为空");
                }
                (DataJobKey::MemSearch, Ok(DataJobValue::MemSearch(rows))) => {
                    let count = rows.len();
                    let mut unique_pids: Vec<u32> = Vec::new();
                    for row in &rows {
                        if let Some(pid) = row
                            .get(1)
                            .and_then(|value| value.trim().parse::<u32>().ok())
                            && pid != 0
                            && !unique_pids.contains(&pid)
                        {
                            unique_pids.push(pid);
                        }
                    }
                    let mut icon_keys: HashMap<u32, Option<String>> = HashMap::new();
                    for pid in unique_pids {
                        let icon = process_icon_for_pid(&self.processes, pid).or_else(|| {
                            let path = crate::windows::system::gui::process_path(pid);
                            if path.is_empty() || path == "-" {
                                None
                            } else {
                                icon_for_path(&path)
                            }
                        });
                        let key = format!("memsearch-pid-{pid}");
                        let icon_key = if self.icons.set_external(&key, icon) {
                            Some(key)
                        } else {
                            None
                        };
                        icon_keys.insert(pid, icon_key);
                    }
                    let mut row_icons = serde_json::Map::new();
                    for (index, row) in rows.iter().enumerate() {
                        if let Some(pid) = row
                            .get(1)
                            .and_then(|value| value.trim().parse::<u32>().ok())
                            && pid != 0
                            && let Some(Some(key)) = icon_keys.get(&pid)
                        {
                            row_icons
                                .insert(index.to_string(), serde_json::Value::String(key.clone()));
                        }
                    }
                    if let Some(def) = self.data.table_mut("memSearch") {
                        def.rows = rows;
                        def.icon_col = Some(0);
                        def.row_icons = serde_json::Value::Object(row_icons);
                    }
                    self.k_search_running = false;
                    self.k_search_status = t!("memory_search_complete", count = count).to_string();
                    log::info!("Memory search completed");
                }
                (DataJobKey::MemSearch, Err(error)) => {
                    log::error!("Memory search failed: {error}");
                    let presented = crate::application::presenter::present_error(&error);
                    let detail = crate::application::presenter::format_message(&presented);
                    self.notify_toast(Some(ToastMessage::from_error(&error)));
                    self.k_search_running = false;
                    self.k_search_status =
                        t!("memory_search_failed", error = detail.as_str()).to_string();
                }
                (DataJobKey::NetworkPorts, Ok(DataJobValue::NetworkPorts(rows))) => {
                    self.apply_network_ports_snapshot(rows);
                }
                (DataJobKey::NetworkPorts, Err(error)) => {
                    log::warn!("Port enumeration failed: {error}；端口列表将显示为空");
                    self.clear_port_highlights();
                    if let Some(def) = self.data.table_mut("ports") {
                        def.icon_col = Some(9);
                    }
                }
                (DataJobKey::NetworkRoutes, Ok(DataJobValue::NetworkRoutes(rows))) => {
                    self.route_apply_rows(rows);
                }
                (DataJobKey::NetworkRoutes, Err(error)) => {
                    log::warn!("Route enumeration failed: {error}；路由表将显示为空");
                }
                (DataJobKey::FirewallRules, Ok(DataJobValue::FirewallRules(list))) => {
                    let crate::windows::network::network::FirewallRuleList {
                        rows,
                        row_classes,
                        enabled,
                    } = list;
                    self.firewall_enabled = enabled;
                    if let Some(def) = self.data.table_mut("firewall") {
                        def.rows = rows;
                        def.row_class = row_classes_json(&row_classes);
                    }
                }
                (DataJobKey::FirewallRules, Err(error)) => {
                    log::warn!(
                        "Firewall rule enumeration failed: {error}；防火墙规则列表将显示为空"
                    );
                }
                (DataJobKey::SectionDump, Ok(DataJobValue::SectionDump(path))) => {
                    log::info!("Dumped section");
                    self.notify_toast(Some(ToastMessage::info(format!("{}: {path}", t!("exported")))));
                }
                (DataJobKey::SectionDump, Err(error)) => {
                    log::error!("Dump section failed: {error}");
                    self.notify_toast(Some(crate::ui::pages::storage::storage_error_toast(error)));
                }
                (DataJobKey::StorageUnlock, Ok(DataJobValue::StorageUnlock(rows))) => {
                    if let Some(def) = self.data.table_mut("unlock") {
                        def.rows = rows;
                    }
                }
                (DataJobKey::StorageUnlock, Err(error)) => {
                    log::warn!("File handle scan failed: {error}；文件解锁列表将显示为空");
                }
                _ => {}
            }
        }
        self.current_toast_window = previous_toast_window;
    }
}
