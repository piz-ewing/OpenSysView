use super::*;

const MEMWRITE_CONFIRM_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

fn translate_virtual_to_physical(pid: u32, address: u64) -> Result<u64, String> {
    let report =
        crate::windows::kernel::address_translation::TranslationReport::query(pid, address)
            .map_err(|error| error.to_string())?;
    let physical = report.response.physical_address;
    if physical == 0 {
        return Err(t!("memrw_virtual_unmapped").to_string());
    }
    Ok(physical)
}

fn memrw_confirm_write(s: &mut MemRwState, kind: MemRwWriteConfirm) -> bool {
    let now = std::time::Instant::now();
    if let Some((armed_kind, deadline)) = s.write_confirm.take()
        && armed_kind == kind
        && now <= deadline
    {
        return true;
    }
    s.write_confirm = Some((kind, now + MEMWRITE_CONFIRM_WINDOW));
    s.status_warn = true;
    s.status_ok = false;
    s.status = t!("memrw_write_confirm_hint").to_string();
    false
}

fn memrw_reset_after_translation(
    app: &mut App,
    s: &mut MemRwState,
    pid: u32,
    had_data: bool,
    auto_read: bool,
) {
    let addr = rw_parse_addr(s).unwrap_or(0);
    let size = rw_parse_size(s).unwrap_or(0);
    s.read_job = None;
    s.write_job = None;
    s.command_job = None;
    rw_clear_loaded_state(s, addr, size);
    s.status.clear();
    s.shown_pid = None;
    s.proc_name.clear();
    s.proc_icon = None;
    if had_data || auto_read {
        mem_read_action(app, s, pid);
    }
}

fn mem_poll_translation_job(app: &mut App, s: &mut MemRwState, pid: u32) {
    use crate::services::background::OneShotPoll;
    let Some(polled) = crate::services::background::poll_slot(&mut s.translation_job) else {
        return;
    };
    let virtual_address = s.translation_virtual.take();
    match polled {
        OneShotPoll::Pending => {}
        OneShotPoll::Ready(Ok(physical_address)) => {
            if !s.physical_mode {
                return;
            }
            let Some(virtual_address) = virtual_address else {
                return;
            };
            s.last_virtual_translation = Some((
                format!("0x{virtual_address:X}"),
                physical_address,
            ));
            s.addr = format!("0x{physical_address:X}");
            log::info!(
                "Translated virtual address 0x{virtual_address:X} to physical 0x{physical_address:X}"
            );
            let had_data = s.has_data;
            let auto_read = s.auto_read;
            memrw_reset_after_translation(app, s, pid, had_data, auto_read);
        }
        OneShotPoll::Ready(Err(error)) => {
            s.physical_mode = false;
            rw_set_error_status(
                s,
                t!("memrw_virtual_to_physical_failed", error = error).to_string(),
            );
        }
        OneShotPoll::Failed => {
            s.physical_mode = false;
            let background_error = t!("error_background_failed").to_string();
            rw_set_error_status(
                s,
                t!(
                    "memrw_virtual_to_physical_failed",
                    error = background_error
                )
                .to_string(),
            );
        }
    }
}

impl App {
    pub fn open_memrw(&mut self, ui: &mut Ui<'_>, pid: Option<u32>) {
        self.open_memrw_at(ui, pid, None);
    }

    pub fn open_memrw_at(&mut self, ui: &mut Ui<'_>, pid: Option<u32>, address: Option<u64>) {
        self.open_memrw_view(ui, pid, address, 0, "memory_read_write");
    }

    pub fn open_kernel_memory(&mut self, ui: &mut Ui<'_>, address: Option<u64>, view: usize) {
        self.open_kernel_memory_range(ui, address, None, view);
    }

    pub fn open_kernel_memory_range(
        &mut self,
        ui: &mut Ui<'_>,
        address: Option<u64>,
        size: Option<u64>,
        view: usize,
    ) {
        let address = address.unwrap_or(0);
        let mut state = MemRwState::default();
        state.dialog_key = format!("memrw-dlg-{}", self.next_win_id + 1);
        state.kernel_address = true;
        state.pid = "0".into();
        state.addr = format!("0x{address:X}");
        if let Some(size) = size.filter(|size| *size > 0) {
            state.size = format!("0x{:X}", size.min(1024 * 1024));
        }
        state.auto_read = true;
        state.view = view;
        let title = t!("memory_read_write").to_string();
        self.open_window_kind(ui, &title, 1220.0, 620.0, WindowKind::MemRw(state));
    }

    pub fn open_physical_memory(&mut self, ui: &mut Ui<'_>, address: u64) {
        if !crate::windows::memory::memory_backend::physical_memory_supported() {
            log::warn!("Physical memory view requested but the current driver does not support it");
            self.notify_toast(Some(ToastMessage::warn(
                t!("physical_memory_unsupported").to_string(),
            )));
            return;
        }
        let mut state = MemRwState::default();
        state.dialog_key = format!("memrw-dlg-{}", self.next_win_id + 1);
        state.physical_mode = true;
        state.kernel_address = true;
        state.pid = "0".into();
        state.addr = format!("0x{address:X}");
        state.auto_read = true;
        state.view = 0;
        let title = t!("memory_read_write").to_string();
        self.open_window_kind(ui, &title, 1220.0, 620.0, WindowKind::MemRw(state));
    }

    pub fn open_memrw_disasm(&mut self, ui: &mut Ui<'_>, pid: Option<u32>, address: Option<u64>) {
        self.open_memrw_view(ui, pid, address, 1, "memory_read_write");
    }

    pub(super) fn open_memrw_view(
        &mut self,
        ui: &mut Ui<'_>,
        pid: Option<u32>,
        address: Option<u64>,
        view: usize,
        title_key: &str,
    ) {
        let mut state = MemRwState::default();
        state.dialog_key = format!("memrw-dlg-{}", self.next_win_id + 1);
        if let Some(pid) = pid {
            state.pid = pid.to_string();
        }
        if let Some(address) = address {
            state.addr = format!("0x{address:X}");
            state.auto_read = true;
        }
        state.view = view;
        let title = t!(title_key).to_string();
        self.open_window_kind(ui, &title, 1220.0, 620.0, WindowKind::MemRw(state));
    }

    pub fn open_filerw_at(&mut self, ui: &mut Ui<'_>, path: String, offset: u64) {
        let mut state = MemRwState::default();
        state.dialog_key = format!("filerw-file-{}", self.next_win_id + 1);
        state.file_mode = true;
        state.path = path;
        state.addr = format!("0x{offset:X}");
        state.size = "0x200".into();
        state.auto_read = true;
        let title = t!("file_read_write").to_string();
        self.open_window_kind(ui, &title, 1220.0, 620.0, WindowKind::MemRw(state));
    }

    pub fn open_section_editor(&mut self, ui: &mut Ui<'_>, path: String) {
        if let Err(error) = crate::windows::system::objects::check_section_read_access(&path) {
            log::error!("Open section failed: {error}");
            let error: crate::application::error::AppError = error.into();
            let permission = crate::windows::system::objects::is_section_permission_error(&error);
            let message = t!("section_read_failed", error = error.to_string()).to_string();
            self.notify_toast(Some(if permission {
                ToastMessage::error(format!("{}: {message}", t!("permission_denied")))
            } else {
                ToastMessage::error(message)
            }));
            return;
        }
        let mut state = MemRwState::default();
        state.dialog_key = format!("section-edit-{}", self.next_win_id + 1);
        state.section_mode = true;
        state.path = path;
        state.addr = "0x0".into();
        state.size = "0x200".into();
        state.auto_read = true;
        let title = t!("section_read_write").to_string();
        self.open_window_kind(ui, &title, 1220.0, 620.0, WindowKind::MemRw(state));
    }

    /// 内存编辑器“加载符号”：在后台线程下载/解析 PDB，完成后若窗口仍打开则刷新，
    /// 否则把结果缓存起来供重新打开时使用。
    pub(super) fn memrw_load_symbols_async(&mut self, s: &mut MemRwState, pid: u32) {
        if rw_is_offset_mode(s) || s.physical_mode {
            return;
        }
        if !s.has_data || s.loaded_size == 0 {
            mem_set_status(s, false, t!("memrw_no_data").to_string());
            return;
        }
        let loaded_addr = s.loaded_addr;
        let key = DataJobKey::MemRwSymbols {
            pid,
            addr: loaded_addr,
        };
        if self.data_jobs.is_pending(&key) {
            s.symbols_loading = true;
            mem_set_status(s, true, t!("memrw_symbols_loading").to_string());
            return;
        }
        let lines = mem_disasm_lines(s);
        let mut addresses: Vec<u64> = lines.iter().map(|line| line.address).collect();
        if addresses.is_empty() {
            addresses.push(loaded_addr);
        }
        s.symbols_auto_attempted = true;
        s.symbols_loading = true;
        mem_set_status(s, true, t!("memrw_symbols_loading").to_string());
        log::debug!("开始后台加载符号");
        let request = crate::application::memory::MemRwSymbolsRequest {
            pid,
            addr: loaded_addr,
            addresses,
            origin: None,
        };
        let _ = self.execute_user(Ok(request));
    }

    pub(crate) fn submit_memrw_symbols_job(
        &mut self,
        pid: u32,
        loaded_addr: u64,
        addresses: Vec<u64>,
    ) {
        use crate::services::background::DataJobValue;
        let key = DataJobKey::MemRwSymbols {
            pid,
            addr: loaded_addr,
        };
        let cache_dir = self.settings.symbol_cache_dir.clone();
        let symbol_repo = self.k_sym_repo;
        self.submit_data_job(
            key,
            move || -> Result<DataJobValue, crate::application::error::AppError> {
                let Some((_module_name, path, module_base, module_size)) =
                    crate::windows::process::process_details::module_containing_address(
                        pid,
                        loaded_addr,
                    )
                else {
                    return Ok(DataJobValue::MemRwSymbols(MemSymbolOutcome::ModuleNotFound));
                };
                match crate::windows::process::process_details::resolve_symbols_with_cache(
                    pid,
                    &path,
                    module_base,
                    module_size,
                    &addresses,
                    &cache_dir,
                    symbol_repo,
                ) {
                    Ok(results) => {
                        let symbols: Vec<(u64, String)> = results
                            .into_iter()
                            .filter_map(|(address, name)| name.map(|name| (address, name)))
                            .collect();
                        if symbols.is_empty() {
                            Ok(DataJobValue::MemRwSymbols(MemSymbolOutcome::NoSymbols))
                        } else {
                            Ok(DataJobValue::MemRwSymbols(MemSymbolOutcome::Loaded {
                                symbols,
                            }))
                        }
                    }
                    Err(error) => Ok(DataJobValue::MemRwSymbols(MemSymbolOutcome::Failed(
                        error.to_string(),
                    ))),
                }
            },
            false,
        );
    }

    /// 合入内存编辑器后台符号结果：窗口仍在原地址则刷新内容，不在则缓存。
    pub(crate) fn finish_memrw_symbols(&mut self, pid: u32, addr: u64, outcome: MemSymbolOutcome) {
        let mut visible = false;
        for state in self.windows.values_mut() {
            let WindowKind::MemRw(s) = &mut state.kind else {
                continue;
            };
            if rw_is_offset_mode(s)
                || s.pid.trim().parse::<u32>().ok() != Some(pid)
                || !s.has_data
                || s.loaded_addr != addr
            {
                continue;
            }
            s.symbols_loading = false;
            visible = true;
            apply_memrw_symbol_outcome(s, &outcome);
        }
        if !rw_is_offset_mode(&self.k_mem)
            && self.k_mem.pid.trim().parse::<u32>().ok() == Some(pid)
            && self.k_mem.has_data
            && self.k_mem.loaded_addr == addr
        {
            self.k_mem.symbols_loading = false;
            visible = true;
            apply_memrw_symbol_outcome(&mut self.k_mem, &outcome);
        }
        match outcome {
            MemSymbolOutcome::Loaded { symbols } => {
                log::info!("符号加载完成");
                if !visible {
                    log::info!("内存编辑器窗口已关闭或地址已变化；符号结果已缓存");
                }
                if self.mem_symbol_cache.len() >= 64 {
                    self.mem_symbol_cache.clear();
                }
                self.mem_symbol_cache.insert((pid, addr), symbols);
            }
            MemSymbolOutcome::NoSymbols => {
                log::error!("未找到符号");
            }
            MemSymbolOutcome::ModuleNotFound => {
                log::error!("未找到所属模块");
            }
            MemSymbolOutcome::Failed(error) => {
                log::error!("加载符号失败：{error}");
            }
        }
    }

    pub(crate) fn memrw_window(&mut self, ui: &mut Ui<'_>, s: &mut MemRwState) {
        s.wake = self.background_wake();
        if let Some(paths) = ui.file_dialog_result(&s.dialog_key) {
            if let Some(path) = paths.first() {
                if let Some(bytes) = s.dump_bytes.take() {
                    let request = crate::application::memory::MemoryDumpSaveJobRequest {
                        path: path.clone(),
                        bytes,
                        wake: self.background_wake(),
                        origin: None,
                    };
                    if let Some(job) = self.execute_user(Ok(request)).submitted_value() {
                        s.dump_save_job = Some(job);
                        s.status = t!("memrw_writing").to_string();
                    }
                }
            } else {
                s.dump_bytes = None;
            }
        }
        let pid = s.pid.trim().parse::<u32>().unwrap_or(0);
        if s.section_mode {
            s.bits = usize::BITS as usize;
            if s.proc_icon.is_none() {
                s.proc_icon = self.icons.get("procs/app.png");
            }
        } else if s.file_mode {
            s.bits = usize::BITS as usize;
            if s.proc_icon.is_none() && !s.path.trim().is_empty() {
                s.proc_icon = crate::windows::process::process_icons::icon_for_path(s.path.trim())
                    .or_else(|| self.icons.get("procs/app.png"));
            }
        } else if s.physical_mode {
            s.bits = usize::BITS as usize;
            s.proc_name = t!("physical_memory").to_string();
            if s.proc_icon.is_none() {
                s.proc_icon = self.icons.get("procs/app.png");
            }
        } else if s.kernel_address {
            s.bits = usize::BITS as usize;
            if s.proc_name != "Kernel" {
                s.proc_name = "Kernel".into();
                s.proc_icon = self.icons.get("procs/app.png");
            }
        } else if s.shown_pid != Some(pid) {
            s.shown_pid = Some(pid);
            if pid == 0 {
                s.proc_name = "System Idle Process".into();
            } else if pid == 4 {
                s.proc_name = "System".into();
            } else if let Some((name, path)) = find_process_info(&self.processes, pid) {
                s.proc_name = name;
                s.proc_icon = crate::ui::windows::process_properties::process_icon_for_pid(
                    &self.processes,
                    pid,
                )
                .or_else(|| {
                    (!path.is_empty())
                        .then(|| crate::windows::process::process_icons::icon_for_path(&path))
                        .flatten()
                });
            } else {
                s.proc_name = format!("PID {pid}");
                s.proc_icon = None;
            }
            if s.proc_icon.is_none() {
                s.proc_icon = self.icons.get("procs/app.png");
            }
            s.bits = crate::windows::process::process_ops::process_bitness(pid) as usize;
        }
        if s.auto_read && !s.initial_read {
            s.initial_read = true;
            mem_read_action(self, s, pid);
        }
        mem_poll_read_job(s);
        mem_poll_write_job(s, pid);
        mem_poll_translation_job(self, s, pid);
        mem_poll_command_job(s);
        mem_poll_dump_jobs(ui, s);
        if s.read_job.is_some() && s.wake.is_none() {
            ui.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if self.data_jobs.is_pending(&DataJobKey::MemRwSymbols {
            pid,
            addr: s.loaded_addr,
        }) {
            ui.request_repaint_after(std::time::Duration::from_millis(100));
        }
        if !rw_is_offset_mode(s) && !s.physical_mode && s.has_data && !s.symbols_auto_attempted {
            s.symbols_auto_attempted = true;
            if let Some(symbols) = self.mem_symbol_cache.get(&(pid, s.loaded_addr)) {
                s.symbols.clear();
                for (address, name) in symbols {
                    s.symbols.insert(*address, name.clone());
                }
            } else {
                let cache_dir = self.settings.symbol_cache_dir.clone();
                mem_load_symbols_cached(s, pid, &cache_dir);
            }
        }
        mem_hex_handle_input(self, ui, s, pid);
        if s.view != 1 {
            s.disasm_focused = false;
        }
        if s.last_view.is_none() {
            s.last_view = Some(s.view);
        }

        let move_address = |app: &mut App, s: &mut MemRwState, pid: u32, delta: i64| {
            if let Ok(addr) = rw_parse_addr(s) {
                let new_addr = if delta < 0 {
                    addr.wrapping_sub(delta.unsigned_abs())
                } else {
                    addr.wrapping_add(delta as u64)
                };
                s.addr = format!("0x{new_addr:X}");
                if s.has_data || s.auto_read {
                    mem_read_action(app, s, pid);
                }
            }
        };
        let previous_physical_mode = s.physical_mode;
        ui.row().w_fill().gap(4).items_center().children(|ui| {
            if s.section_mode {
                ui.text(format!("{}:", t!("section_offset"))).text_sm();
            } else if s.file_mode {
                ui.text(format!("{}:", t!("file_offset"))).text_sm();
            } else {
                let physical_supported =
                    crate::windows::memory::memory_backend::physical_memory_supported();
                if s.physical_mode && !physical_supported {
                    s.physical_mode = false;
                    rw_set_error_status(
                        s,
                        t!("physical_memory_unsupported").to_string(),
                    );
                }
                if physical_supported {
                    let options = [
                        (false, t!("virtual_address").to_string()),
                        (true, t!("physical_address").to_string()),
                    ];
                    ui.select(&mut s.physical_mode, &options).small().w(96);
                } else {
                    ui.text(t!("virtual_address"));
                }
            }
            ui.text_input(&mut s.addr).mono().small().w(280);
            if ui.button("↑").small().clicked() {
                move_address(self, s, pid, -(s.line_width.max(1) as i64));
            }
            if ui.button("↓").small().clicked() {
                move_address(self, s, pid, s.line_width.max(1) as i64);
            }
            ui.text(t!("size_2")).text_sm();
            ui.text_input(&mut s.size).mono().small().w(80);
            if ui
                .button(t!("read_data").to_string())
                .primary()
                .small()
                .clicked()
            {
                mem_read_action(self, s, pid);
            }
            if ui.button(t!("dump_to_file")).small().clicked() {
                match (rw_parse_addr(s), rw_parse_size(s)) {
                    (Ok(addr), Ok(size)) => {
                        let backend = memory_backend(s, pid);
                        if let Err(error) = backend.validate() {
                            rw_set_error_status(s, error.to_string());
                        } else {
                            let name = if s.section_mode || s.file_mode {
                                std::path::Path::new(s.path.trim())
                                    .file_name()
                                    .and_then(|name| name.to_str())
                                    .filter(|name| !name.is_empty())
                                    .map(str::to_owned)
                                    .unwrap_or_else(|| {
                                        if s.section_mode {
                                            "section".to_owned()
                                        } else {
                                            "file".to_owned()
                                        }
                                    })
                            } else if s.proc_name.is_empty() {
                                "memory".to_owned()
                            } else {
                                s.proc_name.clone()
                            };
                            let title = t!("dump_to_file").to_string();
                            let request = crate::application::memory::MemoryBytesReadJobRequest {
                                backend,
                                addr,
                                size,
                                wake: s.wake.clone(),
                                origin: None,
                            };
                            if let Some(job) = self.execute_user(Ok(request)).submitted_value() {
                                s.dump_job = Some(MemDumpJob {
                                    job,
                                    title,
                                    file_name: format!("{name}_{addr:X}_{size:X}.bin"),
                                });
                                s.status = mem_reading_text(s);
                            }
                        }
                    }
                    (Err(error), _) | (_, Err(error)) => {
                        rw_set_error_status(s, error);
                    }
                }
            }
            if s.file_mode {
                ui.text(t!("region_2")).text_sm();
                ui.text_input(&mut s.path).mono().small().w_fill();
            } else if !rw_is_offset_mode(s) {
                ui.text(t!("region_2")).text_sm();
                ui.text_input(&mut s.region).mono().small().w_fill();
            } else {
                ui.spacer();
            }
        });
        if s.physical_mode != previous_physical_mode {
            let switched_to_physical = s.physical_mode;
            if switched_to_physical {
                s.translation_job = None;
                s.translation_virtual = None;
                match rw_parse_addr(s) {
                    Ok(virtual_address) => {
                        s.translation_virtual = Some(virtual_address);
                        let wake = s.wake.clone();
                        s.translation_job =
                            Some(crate::services::background::OneShot::spawn_wake_optional(
                                move || translate_virtual_to_physical(pid, virtual_address),
                                wake,
                            ));
                        s.status_warn = false;
                        s.status_ok = true;
                        s.status = t!("memrw_translating").to_string();
                    }
                    Err(error) => {
                        s.physical_mode = false;
                        rw_set_error_status(s, error);
                    }
                }
            } else {
                s.translation_job = None;
                s.translation_virtual = None;
                if let Some((virtual_text, physical_address)) =
                    s.last_virtual_translation.as_ref()
                    && rw_parse_addr(s).ok() == Some(*physical_address)
                {
                    s.addr = virtual_text.clone();
                    log::info!("Restored virtual address {virtual_text}");
                }
                let had_data = s.has_data;
                let auto_read = s.auto_read;
                memrw_reset_after_translation(self, s, pid, had_data, auto_read);
            }
        }
        ui.row().w_fill().gap(4).items_center().children(|ui| {
            ui.text(t!("data_2")).text_sm();
            ui.text_input(&mut s.data)
                .placeholder(t!("memrw_data_hint"))
                .mono()
                .small()
                .w_fill();
            if ui
                .button(t!("write_data").to_string())
                .outline()
                .small()
                .clicked()
            {
                match parse_mem_write_data(&s.data) {
                    Ok(bytes) => {
                        if memrw_confirm_write(s, MemRwWriteConfirm::WriteData) {
                            mem_write_action(self, s, pid, &bytes);
                        }
                    }
                    Err(error) => {
                        s.write_confirm = None;
                        s.status_warn = false;
                        s.status_ok = false;
                        s.status = t!("memrw_invalid_data", error = error).to_string();
                    }
                }
            }
            if ui
                .button(t!("write_string").to_string())
                .outline()
                .small()
                .clicked()
            {
                if s.data.is_empty() {
                    s.write_confirm = None;
                    s.status_warn = false;
                    s.status_ok = false;
                    s.status = t!("memrw_invalid_data", error = "empty data").to_string();
                } else {
                    let data = s.data.as_bytes().to_vec();
                    if memrw_confirm_write(s, MemRwWriteConfirm::WriteString) {
                        mem_write_action(self, s, pid, &data);
                    }
                }
            }
        });
        ui.row().w_fill().gap(4).items_center().children(|ui| {
            ui.segmented(&mut s.view).small().children(|group| {
                group.item(0usize, t!("hex_view"));
                group.item(1usize, t!("disassemble"));
                group.item(2usize, t!("text_view"));
                group.item(3usize, t!("command"));
            });
            ui.spacer();
            if s.view == 0 {
                ui.select(
                    &mut s.unit_width,
                    &[
                        (1usize, t!("m_1_byte")),
                        (2usize, t!("m_2_bytes")),
                        (4usize, t!("m_4_bytes")),
                        (8usize, t!("m_8_bytes")),
                    ],
                )
                .small()
                .w(76);
                ui.select(
                    &mut s.line_width,
                    &[
                        (16usize, t!("line_width_16_bytes")),
                        (32usize, t!("line_width_32_bytes")),
                        (64usize, t!("line_width_64_bytes")),
                    ],
                )
                .small()
                .w(104);
                ui.select(
                    &mut s.big_endian,
                    &[
                        (false, t!("little_endian_mode").to_string()),
                        (true, t!("big_endian_mode").to_string()),
                    ],
                )
                .small()
                .w(120);
                if ui.button(t!("inspector_toggle")).small().clicked() {
                    s.inspector_open = !s.inspector_open;
                }
            }
        });

        // Main content view
        let menu_flags = MemMenuFlags::from_state(s);
        let mut action: Option<MemRwAction> = None;
        let content_response = match s.view {
            0 => {
                let key = format!("memrw-hex-{}", s.dialog_key);
                let gutter = self.table_gutter_enabled(&key);
                // 保持 hex 视图始终处在同一父级容器下；解析栏只增减兄弟节点。
                // 否则切换解析栏会改变父节点 id，导致表格重建、滚动位置丢失和
                // 依赖树位置的局部状态被重置。
                let (hex_response, _) =
                    ui.row()
                        .w_fill()
                        .h_fill()
                        .gap(6)
                        .children_with_response(|ui| {
                            let (response, _) = ui
                                .container(Style::column().w_fill().h_fill())
                                .children_with_response(|ui| {
                                    let response =
                                        mem_hex_view(self, ui, s, gutter, menu_flags, &mut action);
                                    if let Some(response) = response.as_ref() {
                                        self.update_table_gutter(ui, &key, response);
                                    }
                                    response
                                });
                            if s.inspector_open {
                                mem_data_inspector_pane(ui, s);
                            }
                            response
                        });
                hex_response
            }
            1 => Some(mem_disasm_view(self, ui, s, menu_flags, &mut action)),
            2 => {
                let text_key = (s.data_generation, s.mem_encoding);
                let cache_matches = s
                    .text_cache
                    .as_ref()
                    .is_some_and(|(generation, encoding, _)| (*generation, *encoding) == text_key);
                if !cache_matches {
                    let decoded = if s.has_data {
                        mem_decode_text(&s.bytes, s.mem_encoding)
                    } else {
                        String::new()
                    };
                    s.text_cache = Some((text_key.0, text_key.1, decoded));
                }
                let text_empty = s
                    .text_cache
                    .as_ref()
                    .is_none_or(|(_, _, text)| text.is_empty());
                let placeholder = if text_empty {
                    if s.read_job.is_some() && !s.has_data {
                        mem_reading_text(s)
                    } else {
                        mem_waiting_text(s)
                    }
                } else {
                    String::new()
                };
                // 整个内容区就是一个只读多行编辑框，点在文本或空白处都能
                // 聚焦、选择、复制和滚动。
                let text = &mut s.text_cache.as_mut().expect("text cache initialized").2;
                let response = ui
                    .text_input(text)
                    .multiline(1)
                    .read_only()
                    .mono()
                    .small()
                    .w_fill()
                    .h_fill()
                    .placeholder(placeholder)
                    .response();
                Some(response)
            }
            _ => {
                let placeholder = if s.output.is_empty() {
                    t!("memrw_no_data").to_string()
                } else {
                    String::new()
                };
                let output_len = s.output.len();
                let response = ui
                    .text_input(&mut s.output)
                    .multiline(1)
                    .read_only()
                    .mono()
                    .small()
                    .w_fill()
                    .h_fill()
                    .placeholder(placeholder)
                    .response();
                if s.output_jump_pending {
                    ui.select_text(&response, output_len..output_len);
                    s.output_jump_pending = false;
                    ui.request_repaint();
                }
                Some(response)
            }
        };
        // 通用菜单快捷键：由当前控件上下文的 MenuSpec 自动分发（例如刷新 F5）。
        if action.is_none()
            && matches!(s.view, 0 | 1)
            && !ui.input().shortcuts.is_empty()
            && ((s.view == 0 && s.hex_focused) || (s.view == 1 && s.disasm_focused))
        {
            let spec = mem_menu_spec(MemMenuFlags::from_state(s));
            if let Some(dispatched) = menu::dispatch_menu_shortcuts(ui, &spec) {
                action = Some(dispatched);
            }
        }
        // 控件特有的编辑快捷键（Ctrl+C/V/Z/A 等）排在通用注册下面；
        // 是否生效同样以 mem_menu_spec 的 enabled 为准。
        if action.is_none() {
            action = mem_edit_shortcut_action(ui, s);
        }
        if action.is_none()
            && !matches!(s.view, 2 | 3)
            && let Some(response) = content_response
        {
            mem_show_context_menu(ui, s, &response, &mut action);
        }
        if let Some(action) = action {
            if matches!(action, MemRwAction::LoadSymbols) {
                self.memrw_load_symbols_async(s, pid);
            } else if matches!(action, MemRwAction::CommitEdits) {
                if memrw_confirm_write(s, MemRwWriteConfirm::CommitEdits) {
                    mem_apply_action(self, ui, s, pid, action);
                }
            } else {
                mem_apply_action(self, ui, s, pid, action);
            }
        }

        // Status row: target / status / edits
        ui.row().w_fill().gap(6).items_center().children(|ui| {
            if s.section_mode {
                ui.text(t!("section_target")).text_sm();
                if let Some(icon) = s.proc_icon.as_ref() {
                    ui.image(icon).size(16, 16);
                }
                ui.text(s.path.trim()).selectable().truncate();
            } else if s.file_mode {
                ui.text(format!("{}:", t!("file"))).text_sm();
                if let Some(icon) = s.proc_icon.as_ref() {
                    ui.image(icon).size(16, 16);
                }
                let file_name = std::path::Path::new(s.path.trim())
                    .file_name()
                    .and_then(|name| name.to_str())
                    .filter(|name| !name.is_empty())
                    .unwrap_or("-")
                    .to_owned();
                ui.text(file_name).selectable();
            } else if s.physical_mode {
                ui.text(t!("physical_memory")).text_sm();
                if let Some(icon) = s.proc_icon.as_ref() {
                    ui.image(icon).size(16, 16);
                }
            } else {
                ui.text(t!("pid_2")).text_sm();
                ui.text_input(&mut s.pid).mono().small().w(66);
                ui.vertical_separator();
                ui.text(t!("process_name_2")).text_sm();
                if let Some(icon) = s.proc_icon.as_ref() {
                    ui.image(icon).size(16, 16);
                }
                ui.text(&s.proc_name).selectable();
            }
            ui.vertical_separator();
            let (warning, success, danger) =
                (ui.theme().warning, ui.theme().success, ui.theme().danger);
            let color = if s.status_warn {
                warning
            } else if s.status_ok {
                success
            } else {
                danger
            };
            ui.text(&s.status).text_sm().text_color(color).truncate();
            if !s.edits.is_empty() {
                ui.text(t!("memrw_uncommitted_changes"))
                    .text_sm()
                    .text_color(warning);
            }
            ui.spacer();
        });

        // Command row
        ui.row().w_fill().gap(4).items_center().children(|ui| {
            ui.text(t!("command_2")).text_sm();
            let input_response = ui
                .text_input(&mut s.cmd)
                .placeholder(t!("memrw_command_hint"))
                .mono()
                .small()
                .w_fill()
                .response();
            crate::ui::controls::command_history::handle_history_keys(
                ui,
                &mut s.cmd,
                &input_response,
                &s.cmd_history,
                &mut s.cmd_hist_idx,
            );
            let submitted = input_response.submitted();
            let run_clicked = ui.button(t!("run")).small().clicked();
            if submitted || run_clicked {
                mem_execute_command(self, s, pid);
            }
            if ui.button(t!("help")).small().clicked() {
                s.cmd = ".help".into();
                let end = s.cmd.len();
                ui.select_text(&input_response, end..end);
                mem_execute_command(self, s, pid);
            }
        });
        if s.last_view != Some(s.view) {
            s.last_view = Some(s.view);
            if s.has_data || s.auto_read {
                mem_read_action(self, s, pid);
            }
        }
    }
}
