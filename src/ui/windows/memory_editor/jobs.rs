use super::*;

pub(in crate::ui::windows) fn mem_load_symbols_cached(
    s: &mut MemRwState,
    pid: u32,
    cache_dir: &str,
) -> usize {
    if !s.has_data || s.loaded_size == 0 {
        return 0;
    }
    let lines = mem_disasm_lines(s);
    let mut addresses: Vec<u64> = lines.iter().map(|line| line.address).collect();
    if addresses.is_empty() {
        addresses.push(s.loaded_addr);
    }
    let results = if s.kernel_address {
        let modules = crate::windows::kernel::drivers::system_module_images();
        let Some((_, base, size, path)) = modules.iter().find(|(_, base, size, _)| {
            *size > 0
                && s.loaded_addr >= *base
                && s.loaded_addr < base.saturating_add(u64::from(*size))
        }) else {
            return 0;
        };
        let Ok(Some(results)) =
            crate::windows::process::process_details::resolve_kernel_symbols_from_cache(
                path,
                *base,
                u64::from(*size),
                &addresses,
                cache_dir,
            )
        else {
            return 0;
        };
        results
    } else {
        let Some((_module_name, path, module_base, module_size)) =
            crate::windows::process::process_details::module_containing_address(pid, s.loaded_addr)
        else {
            return 0;
        };
        let Ok(Some(results)) =
            crate::windows::process::process_details::resolve_symbols_from_cache(
                pid,
                &path,
                module_base,
                module_size,
                &addresses,
                cache_dir,
            )
        else {
            return 0;
        };
        results
    };
    s.symbols.clear();
    for (address, name) in results {
        if let Some(name) = name {
            s.symbols.insert(address, name);
        }
    }
    let count = s.symbols.len();
    if count > 0 {
        log::info!("Auto-loaded cached symbols into memory editor");
    }
    count
}

pub(in crate::ui::windows) fn apply_memrw_symbol_outcome(
    s: &mut MemRwState,
    outcome: &MemSymbolOutcome,
) {
    match outcome {
        MemSymbolOutcome::Loaded { symbols } => {
            s.symbols.clear();
            for (address, name) in symbols {
                s.symbols.insert(*address, name.clone());
            }
            let count = s.symbols.len();
            mem_set_status(
                s,
                true,
                t!("memrw_symbols_loaded", count = count).to_string(),
            );
        }
        MemSymbolOutcome::NoSymbols => {
            let error = t!("memrw_no_symbols").to_string();
            mem_set_status(
                s,
                false,
                t!("memrw_symbols_failed", error = error).to_string(),
            );
        }
        MemSymbolOutcome::ModuleNotFound => {
            let error = t!("memrw_symbol_module_not_found").to_string();
            mem_set_status(
                s,
                false,
                t!("memrw_symbols_failed", error = error).to_string(),
            );
        }
        MemSymbolOutcome::Failed(error) => {
            mem_set_status(
                s,
                false,
                t!("memrw_symbols_failed", error = error.as_str()).to_string(),
            );
        }
    }
}

pub(in crate::ui::windows) fn hex_undo_edit(
    edits: &mut HashMap<usize, u8>,
    undo_stack: &mut Vec<Vec<(usize, Option<u8>)>>,
) -> bool {
    let Some(changes) = undo_stack.pop() else {
        return false;
    };
    apply_edit_changes(edits, changes);
    true
}

pub(in crate::ui::windows) fn apply_edit_changes(
    edits: &mut HashMap<usize, u8>,
    changes: Vec<(usize, Option<u8>)>,
) {
    for (index, previous) in changes.into_iter().rev() {
        match previous {
            Some(value) => {
                edits.insert(index, value);
            }
            None => {
                edits.remove(&index);
            }
        }
    }
}

pub(in crate::ui::windows) fn mem_sync_edit_status(s: &mut MemRwState) {
    s.status_warn = false;
    s.status_ok = true;
    s.status = if s.edits.is_empty() {
        t!("memrw_no_uncommitted_changes").to_string()
    } else {
        t!("memrw_edits_pending", count = s.edits.len()).to_string()
    };
}

pub(in crate::ui::windows) fn mem_set_status(s: &mut MemRwState, ok: bool, text: String) {
    s.status_warn = false;
    s.status_ok = ok;
    s.status = text;
}

pub(in crate::ui::windows) fn mem_copy_text(
    app: &mut App,
    s: &mut MemRwState,
    text: &str,
    invisible_chars: usize,
) {
    let request = crate::application::shell::SetClipboardTextRequest::new(text).with_origin(
        crate::application::operation::UiOrigin {
            page: "memory_editor",
            entry: "copy",
        },
    );
    match app.execute_user(Ok(request)).completed() {
        Some(0) => mem_set_status(s, false, t!("memrw_copy_empty").to_string()),
        Some(_) if invisible_chars > 0 => {
            s.status_ok = true;
            s.status_warn = true;
            s.status = t!("memrw_copy_invisible", count = invisible_chars).to_string();
            log::info!("Copied memory text to clipboard with non-printable bytes shown as '.'");
        }
        Some(_) => {
            mem_set_status(s, true, t!("copied_to_clipboard").to_string());
            log::info!("Copied memory text to clipboard");
        }
        None => {}
    }
}

pub(in crate::ui::windows) fn mem_apply_action(
    app: &mut App,
    ui: &mut Ui<'_>,
    s: &mut MemRwState,
    pid: u32,
    action: MemRwAction,
) {
    match action {
        MemRwAction::Refresh => {
            if s.file_mode {
                log::info!("Refresh file editor");
            } else {
                log::info!("Refresh memory editor");
            }
            mem_read_action(app, s, pid);
        }
        MemRwAction::Copy | MemRwAction::CopyAs(_) => {
            let format = match action {
                MemRwAction::CopyAs(format) => format,
                _ if s.view == 0 && s.text_mode => MemCopyFormat::Text,
                _ => MemCopyFormat::HexSpaced,
            };
            let mut invisible_chars = 0usize;
            let text = match s.view {
                0 => {
                    let indices = mem_hex_selection_indices(s);
                    if indices.is_empty() {
                        None
                    } else {
                        if format == MemCopyFormat::Text {
                            invisible_chars = indices
                                .iter()
                                .filter(|index| {
                                    let byte = mem_byte_value(s, **index);
                                    !(0x20..0x7F).contains(&byte)
                                })
                                .count();
                        }
                        Some(mem_format_selection_text(s, &indices, format))
                    }
                }
                1 => {
                    let lines = mem_disasm_lines(s);
                    let mut indices: Vec<usize> = s.disasm_selection.iter().copied().collect();
                    indices.sort_unstable();
                    let text = indices
                        .iter()
                        .filter_map(|index| lines.get(*index))
                        .map(|line| format!("{}\t{}\t{}", line.addr_text, line.hex, line.text))
                        .collect::<Vec<_>>()
                        .join("\n");
                    (!text.is_empty()).then_some(text)
                }
                2 if s.has_data => Some(mem_decode_text(&s.bytes, s.mem_encoding)),
                3 => (!s.output.is_empty()).then(|| s.output.clone()),
                _ => None,
            };
            if let Some(text) = text
                && !text.is_empty()
            {
                mem_copy_text(app, s, &text, invisible_chars);
            } else {
                mem_set_status(s, false, t!("memrw_no_selection").to_string());
            }
        }
        MemRwAction::PasteText => {
            let Some(text) = ui.clipboard_text() else {
                mem_set_status(s, false, t!("memrw_paste_empty").to_string());
                return;
            };
            match mem_encode_text(&text, s.mem_encoding) {
                Ok(bytes) => match mem_paste_bytes(s, &bytes) {
                    Ok(count) => {
                        mem_set_status(
                            s,
                            true,
                            t!("memrw_paste_success", count = count).to_string(),
                        );
                        log::info!("Pasted text bytes into memory editor");
                    }
                    Err(error) => mem_set_status(s, false, error),
                },
                Err(error) => mem_set_status(
                    s,
                    false,
                    t!("memrw_encode_failed", error = error).to_string(),
                ),
            }
        }
        MemRwAction::PasteHex => {
            let Some(text) = ui.clipboard_text() else {
                mem_set_status(s, false, t!("memrw_paste_empty").to_string());
                return;
            };
            let normalized = mem_normalize_paste_hex(&text);
            let parsed = if normalized.trim().is_empty() {
                Err("empty data".to_owned())
            } else {
                parse_mem_write_data(&normalized)
            };
            match parsed {
                Ok(bytes) => match mem_paste_bytes(s, &bytes) {
                    Ok(count) => {
                        mem_set_status(
                            s,
                            true,
                            t!("memrw_paste_success", count = count).to_string(),
                        );
                        log::info!("Pasted hex bytes into memory editor");
                    }
                    Err(error) => mem_set_status(s, false, error),
                },
                Err(error) => mem_set_status(
                    s,
                    false,
                    t!("memrw_paste_invalid_hex", error = error).to_string(),
                ),
            }
        }
        MemRwAction::Undo => {
            if hex_undo_edit(&mut s.edits, &mut s.undo_stack) {
                mem_sync_edit_status(s);
                log::info!("Undo memory editor edit");
            }
        }
        MemRwAction::CommitEdits => {
            if !s.edits.is_empty() {
                log::info!("Commit editor edits");
                if let Err(error) = mem_commit_hex_edits(s, pid) {
                    log::error!("Commit editor edits failed: {error}");
                }
            }
        }
        MemRwAction::DiscardEdits => {
            s.edits.clear();
            s.undo_stack.clear();
            mem_set_status(s, true, t!("memrw_discarded").to_string());
            log::info!("Discarded memory editor edits");
        }
        MemRwAction::RestoreSelection => {
            let mut count = 0usize;
            let mut changes = Vec::new();
            let indices: Vec<usize> = s.hex_selection.iter().collect();
            for index in indices {
                let previous = s.edits.get(&index).copied();
                if s.edits.remove(&index).is_some() {
                    changes.push((index, previous));
                    count += 1;
                }
            }
            if !changes.is_empty() {
                s.undo_stack.push(changes);
            }
            mem_set_status(
                s,
                true,
                t!("memrw_restored_selection", count = count).to_string(),
            );
        }
        MemRwAction::Encoding(encoding) => {
            s.mem_encoding = encoding.min(4);
            log::info!("Memory editor text encoding");
        }
        MemRwAction::Decimal(decimal) => s.decimal = decimal,
        MemRwAction::Signed(signed) => s.signed = signed,
        MemRwAction::LoadSymbols => {
            // 符号下载在 `memrw_window` 中异步提交，这里不处理。
        }
        MemRwAction::ToggleOnlyData => {
            s.only_data = !s.only_data;
            if s.only_data {
                s.text_mode = false;
            }
        }
        MemRwAction::ToggleShowOffset => s.show_offset = !s.show_offset,
        MemRwAction::UnitWidth(width) => s.unit_width = width.clamp(1, 8),
        MemRwAction::LineWidth(width) => s.line_width = width.clamp(1, 64),
        MemRwAction::BigEndian(big) => s.big_endian = big,
        MemRwAction::OpenNotepad => match mem_notepad_content(s) {
            Ok(content) => {
                let request = crate::application::files::OpenTextInNotepadRequest::new(
                    pid,
                    s.loaded_addr,
                    content,
                )
                .with_origin(crate::application::operation::UiOrigin {
                    page: "memory_editor",
                    entry: "open_notepad",
                });
                if let Some(job) = app.execute_user(Ok(request)).submitted_value() {
                    s.notepad_job = Some(job);
                }
            }
            Err(error) => mem_set_status(
                s,
                false,
                t!("memrw_notepad_failed", error = error).to_string(),
            ),
        },
        MemRwAction::SelectAll => {
            if s.view == 0 && s.has_data {
                s.hex_selection = ByteSelection::from_range(0, s.loaded_size);
                s.hex_anchor = Some(0);
                s.hex_cursor = None;
                s.hex_low_nibble = false;
            } else if s.view == 1 && s.has_data {
                let count = mem_disasm_lines(s).len();
                s.disasm_selection = (0..count).collect();
                s.disasm_anchor = Some(0);
            } else {
                mem_set_status(s, false, t!("memrw_no_selection").to_string());
            }
        }
    }
}

pub(in crate::ui::windows) fn memory_backend(s: &MemRwState, pid: u32) -> Arc<dyn MemoryBackend> {
    let kind = if s.file_mode {
        MemoryBackendKind::File(s.path.trim().to_owned())
    } else if s.section_mode {
        MemoryBackendKind::Section(s.path.trim().to_owned())
    } else if s.physical_mode {
        MemoryBackendKind::Physical
    } else {
        MemoryBackendKind::System(pid)
    };
    create_memory_backend(kind)
}

pub(in crate::ui::windows) fn rw_is_offset_mode(s: &MemRwState) -> bool {
    s.file_mode || s.section_mode
}

pub(in crate::ui::windows) fn mem_reading_text(s: &MemRwState) -> String {
    if s.section_mode {
        t!("section_reading").to_string()
    } else if s.file_mode {
        t!("filerw_reading").to_string()
    } else {
        t!("memrw_reading").to_string()
    }
}

pub(in crate::ui::windows) fn mem_waiting_text(s: &MemRwState) -> String {
    if s.section_mode {
        t!("section_content_not_read").to_string()
    } else if s.file_mode {
        t!("file_content_has_not_been_read_yet").to_string()
    } else {
        t!("memrw_no_data").to_string()
    }
}

pub(in crate::ui::windows) fn mem_apply_loaded(
    s: &mut MemRwState,
    addr: u64,
    size: usize,
    result: Result<MemReadData, AppError>,
) -> Result<(), AppError> {
    let address_changed = s.has_data && s.loaded_addr != addr;
    match result {
        Ok(MemReadData { bytes, region }) => {
            if address_changed {
                s.edits.clear();
                s.undo_stack.clear();
                s.symbols.clear();
            }
            s.bytes = bytes;
            s.loaded_addr = addr;
            s.loaded_size = size;
            s.has_data = true;
            s.data_generation = s.data_generation.wrapping_add(1);
            s.symbols_auto_attempted = false;
            s.symbols_loading = false;
            s.hex_selection.clear();
            s.hex_anchor = None;
            s.disasm_selection.clear();
            s.disasm_anchor = None;
            s.disasm_cursor = None;
            s.disasm_viewport = None;
            if s.hex_cursor.is_some_and(|cursor| cursor >= size) {
                s.hex_cursor = None;
            }
            s.region = region;
            Ok(())
        }
        Err(error) => {
            s.bytes.clear();
            s.has_data = false;
            s.loaded_addr = addr;
            s.loaded_size = size;
            s.edits.clear();
            s.undo_stack.clear();
            s.symbols.clear();
            s.symbols_auto_attempted = false;
            s.symbols_loading = false;
            s.hex_cursor = None;
            s.hex_selection.clear();
            s.hex_anchor = None;
            s.disasm_selection.clear();
            s.disasm_anchor = None;
            s.disasm_cursor = None;
            s.disasm_viewport = None;
            s.region.clear();
            Err(error)
        }
    }
}

pub(in crate::ui::windows) fn rw_parse_addr(s: &MemRwState) -> Result<u64, String> {
    if rw_is_offset_mode(s) {
        parse_hex_u64(&s.addr).ok_or_else(|| {
            if s.section_mode {
                t!("section_invalid_offset").to_string()
            } else {
                t!("filerw_invalid_offset").to_string()
            }
        })
    } else {
        parse_mem_u64(&s.addr).ok_or_else(|| t!("memrw_invalid_address").to_string())
    }
}

pub(in crate::ui::windows) fn rw_parse_size(s: &MemRwState) -> Result<usize, String> {
    parse_mem_u64(&s.size)
        .filter(|size| *size > 0 && *size <= 1024 * 1024)
        .map(|size| size as usize)
        .ok_or_else(|| {
            if s.section_mode {
                t!("section_invalid_length").to_string()
            } else if s.file_mode {
                t!("filerw_invalid_length").to_string()
            } else {
                t!("memrw_invalid_size").to_string()
            }
        })
}

pub(in crate::ui::windows) fn rw_set_error_status(s: &mut MemRwState, text: String) {
    s.status_warn = false;
    s.status_ok = false;
    s.status = text;
}

pub(in crate::ui::windows) fn rw_clear_loaded_state(s: &mut MemRwState, addr: u64, size: usize) {
    s.bytes.clear();
    s.has_data = false;
    s.loaded_addr = addr;
    s.loaded_size = size;
    s.edits.clear();
    s.undo_stack.clear();
    s.symbols.clear();
    s.symbols_auto_attempted = false;
    s.symbols_loading = false;
    s.hex_cursor = None;
    s.hex_low_nibble = false;
    s.hex_selection.clear();
    s.hex_anchor = None;
    s.disasm_selection.clear();
    s.disasm_anchor = None;
    s.disasm_cursor = None;
    s.disasm_viewport = None;
    s.disasm_focused = false;
    s.text_mode = false;
    s.hex_focused = false;
    s.region.clear();
}

pub(in crate::ui::windows) fn mem_read_action(app: &mut App, s: &mut MemRwState, pid: u32) {
    let addr = match rw_parse_addr(s) {
        Ok(addr) => addr,
        Err(error) => {
            rw_set_error_status(s, error);
            return;
        }
    };
    let size = match rw_parse_size(s) {
        Ok(size) => size,
        Err(error) => {
            rw_set_error_status(s, error);
            return;
        }
    };
    // 新读取完成前保留当前内容，避免点击地址步进/读取时 hex 区域先清空再重建造成闪烁；
    // 读取失败或成功切换地址时由 `mem_poll_read_job` / `mem_apply_loaded` 统一清理。
    let backend = memory_backend(s, pid);
    if let Err(error) = backend.validate() {
        rw_set_error_status(s, error.to_string());
        return;
    }
    let reading_text = backend.reading_text();
    let request = crate::application::memory::MemoryReadJobRequest {
        backend,
        addr,
        size,
        wake: s.wake.clone(),
        origin: None,
    };
    let Some(job) = app.execute_user(Ok(request)).submitted_value() else {
        return;
    };
    s.read_job = Some((job, addr, size));
    s.status_warn = false;
    s.status_ok = true;
    s.status = reading_text;
}

pub(in crate::ui::windows) fn mem_poll_read_job(s: &mut MemRwState) {
    let Some((mut job, request_addr, request_size)) = s.read_job.take() else {
        return;
    };
    match job.poll() {
        OneShotPoll::Pending => {
            s.read_job = Some((job, request_addr, request_size));
        }
        OneShotPoll::Ready(result) => {
            let current_addr = if rw_is_offset_mode(s) {
                parse_hex_u64(&s.addr)
            } else {
                parse_mem_u64(&s.addr)
            };
            let current_size = parse_mem_u64(&s.size)
                .filter(|size| *size > 0 && *size <= 1024 * 1024)
                .map(|size| size as usize);
            if current_addr == Some(request_addr) && current_size == Some(request_size) {
                if rw_is_offset_mode(s) {
                    match result {
                        Ok(data) => {
                            if !s.has_data || s.loaded_addr != request_addr {
                                s.edits.clear();
                                s.undo_stack.clear();
                            }
                            s.loaded_addr = request_addr;
                            s.bytes = data.bytes;
                            s.loaded_size = s.bytes.len();
                            s.has_data = true;
                            s.data_generation = s.data_generation.wrapping_add(1);
                            s.hex_selection.clear();
                            s.hex_anchor = None;
                            s.disasm_selection.clear();
                            s.disasm_anchor = None;
                            s.disasm_cursor = None;
                            s.disasm_viewport = None;
                            if s.hex_cursor.is_some_and(|cursor| cursor >= s.loaded_size) {
                                s.hex_cursor = None;
                            }
                            s.status_warn = false;
                            s.status_ok = true;
                            s.status = if s.section_mode {
                                t!(
                                    "section_read_success",
                                    offset = format!("{:X}", request_addr),
                                    size = format!("{:X}", s.loaded_size)
                                )
                                .to_string()
                            } else {
                                t!(
                                    "filerw_read_success",
                                    offset = format!("{:X}", request_addr),
                                    size = format!("{:X}", s.loaded_size)
                                )
                                .to_string()
                            };
                        }
                        Err(error) => {
                            rw_clear_loaded_state(s, request_addr, request_size);
                            if s.section_mode {
                                let warn =
                                    crate::windows::system::objects::is_section_permission_error(
                                        &error,
                                    );
                                rw_set_error_status(
                                    s,
                                    t!("section_read_failed", error = error.to_string())
                                        .to_string(),
                                );
                                s.status_warn = warn;
                            } else {
                                rw_set_error_status(
                                    s,
                                    t!("filerw_read_failed", error = error.to_string()).to_string(),
                                );
                            }
                        }
                    }
                } else {
                    match mem_apply_loaded(s, request_addr, request_size, result) {
                        Ok(()) => {
                            s.status_warn = false;
                            s.status_ok = true;
                            s.status = t!(
                                "memrw_read_success",
                                addr = format!("{:X}", s.loaded_addr),
                                size = format!("{:X}", s.loaded_size)
                            )
                            .to_string();
                        }
                        Err(error) => {
                            rw_set_error_status(
                                s,
                                t!("memrw_read_failed", error = error.to_string()).to_string(),
                            );
                        }
                    }
                }
            }
        }
        OneShotPoll::Failed => {
            let error = "reader failed".to_owned();
            if rw_is_offset_mode(s) {
                rw_clear_loaded_state(s, request_addr, request_size);
                if s.section_mode {
                    rw_set_error_status(s, t!("section_read_failed", error = error).to_string());
                } else {
                    rw_set_error_status(s, t!("filerw_read_failed", error = error).to_string());
                }
            } else {
                rw_set_error_status(s, t!("memrw_read_failed", error = error).to_string());
            }
        }
    }
}

pub(in crate::ui::windows) fn mem_write_action(
    app: &mut App,
    s: &mut MemRwState,
    pid: u32,
    data: &[u8],
) {
    if s.write_job.is_some() {
        return;
    }
    let addr = match rw_parse_addr(s) {
        Ok(addr) => addr,
        Err(error) => {
            rw_set_error_status(s, error);
            return;
        }
    };
    let backend = memory_backend(s, pid);
    if let Err(error) = backend.validate() {
        rw_set_error_status(s, error.to_string());
        return;
    }
    let read_size = if rw_is_offset_mode(s) {
        match rw_parse_size(s) {
            Ok(size) => size,
            Err(error) => {
                rw_set_error_status(s, error);
                return;
            }
        }
    } else {
        rw_parse_size(s).unwrap_or(data.len().max(1))
    };
    let payload = data.to_vec();
    let data_len = payload.len();
    let request = crate::application::memory::MemoryWriteJobRequest {
        backend,
        addr,
        payload,
        read_size,
        wake: s.wake.clone(),
        origin: None,
    };
    let Some(job) = app.execute_user(Ok(request)).submitted_value() else {
        return;
    };
    s.write_job = Some(MemWriteJob {
        job,
        addr,
        read_size,
        data_len,
    });
    s.status = mem_reading_text(s);
}

pub(in crate::ui::windows) fn mem_poll_write_job(s: &mut MemRwState, pid: u32) {
    let Some(mut pending) = s.write_job.take() else {
        return;
    };
    match pending.job.poll() {
        OneShotPoll::Pending => {
            s.write_job = Some(pending);
        }
        OneShotPoll::Failed => {
            rw_set_error_status(
                s,
                t!(
                    "memrw_write_failed",
                    error = "background task failed".to_owned()
                )
                .to_string(),
            );
        }
        OneShotPoll::Ready(outcome) => {
            let backend = memory_backend(s, pid);
            match outcome {
                MemWriteOutcome::Success { read } => {
                    s.edits.clear();
                    s.undo_stack.clear();
                    match read {
                        Ok(result) => {
                            let loaded_size = if rw_is_offset_mode(s) {
                                result.bytes.len()
                            } else {
                                pending.read_size
                            };
                            if let Err(error) =
                                mem_apply_loaded(s, pending.addr, loaded_size, Ok(result))
                            {
                                rw_set_error_status(
                                    s,
                                    backend.read_failed_text(&error.to_string()),
                                );
                                return;
                            }
                            s.status_warn = false;
                            s.status_ok = true;
                            s.status = backend.write_success_text(pending.addr, pending.data_len);
                        }
                        Err(error) => {
                            if rw_is_offset_mode(s) {
                                s.status_warn = backend.permission_warn(&error);
                                s.status_ok = false;
                                s.status = backend.read_failed_text(&error.to_string());
                            } else {
                                log::error!("内存写入成功但重新读取失败：{error}");
                                s.status_warn = false;
                                s.status_ok = true;
                                s.status =
                                    backend.write_success_text(pending.addr, pending.data_len);
                            }
                        }
                    }
                }
                MemWriteOutcome::Partial { written } => {
                    let error = format!("written {written}/{} bytes", pending.data_len);
                    s.status_warn = false;
                    s.status_ok = false;
                    s.status = backend.write_failed_text(&error);
                }
                MemWriteOutcome::Failed { error, warn } => {
                    s.status_warn = warn;
                    s.status_ok = false;
                    s.status = backend.write_failed_text(&error.to_string());
                }
            }
        }
    }
}

pub(in crate::ui::windows) fn mem_format_command_output(
    s: &mut MemRwState,
    addr: u64,
    width: usize,
    line_width: usize,
    result: Result<Vec<u8>, AppError>,
) {
    match result {
        Ok(bytes) => {
            if width == 1 {
                s.output
                    .push_str(&mem_format_hex_dump(addr, &bytes, line_width));
            } else {
                for (index, chunk) in bytes.chunks(width).enumerate() {
                    let row_addr = addr.wrapping_add((index * width) as u64);
                    let mut value = 0u64;
                    for (offset, byte) in chunk.iter().enumerate() {
                        value |= (*byte as u64) << (offset * 8);
                    }
                    s.output.push_str(&format!(
                        "{row_addr:016X}  {:0width$X}\n",
                        value,
                        width = width * 2
                    ));
                }
            }
        }
        Err(error) => {
            let error = error.to_string();
            let message = if s.section_mode {
                t!("section_read_failed", error = error).to_string()
            } else if s.file_mode {
                t!("filerw_read_failed", error = error).to_string()
            } else {
                t!("memrw_read_failed", error = error).to_string()
            };
            s.output.push_str(&message);
            s.output.push('\n');
        }
    }
    s.output_jump_pending = true;
    s.view = 3;
}

pub(in crate::ui::windows) fn mem_poll_command_job(s: &mut MemRwState) {
    let Some(mut pending) = s.command_job.take() else {
        return;
    };
    match pending.job.poll() {
        OneShotPoll::Pending => {
            s.command_job = Some(pending);
        }
        OneShotPoll::Failed => {
            mem_format_command_output(
                s,
                pending.addr,
                pending.width,
                pending.line_width,
                Err(AppError::Background(BackgroundError::Panicked)),
            );
        }
        OneShotPoll::Ready(result) => {
            mem_format_command_output(s, pending.addr, pending.width, pending.line_width, result);
        }
    }
}

pub(in crate::ui::windows) fn mem_poll_dump_jobs(ui: &mut Ui<'_>, s: &mut MemRwState) {
    if let Some(mut pending) = s.dump_job.take() {
        match pending.job.poll() {
            OneShotPoll::Pending => s.dump_job = Some(pending),
            OneShotPoll::Ready(Ok(bytes)) => {
                s.dump_bytes = Some(bytes);
                ui.show_file_dialog(
                    &s.dialog_key,
                    FileDialog::save_file()
                        .title(pending.title)
                        .file_name(pending.file_name),
                );
            }
            OneShotPoll::Ready(Err(error)) => {
                rw_set_error_status(
                    s,
                    t!("memrw_dump_failed", error = error.to_string()).to_string(),
                );
            }
            OneShotPoll::Failed => {
                rw_set_error_status(
                    s,
                    t!(
                        "memrw_dump_failed",
                        error = "background task failed".to_owned()
                    )
                    .to_string(),
                );
            }
        }
    }
    if let Some(mut pending) = s.dump_save_job.take() {
        match pending.poll() {
            OneShotPoll::Pending => s.dump_save_job = Some(pending),
            OneShotPoll::Ready(Ok(())) => {
                s.status_warn = false;
                s.status_ok = true;
                s.status = t!("memrw_dump_success").to_string();
            }
            OneShotPoll::Ready(Err(error)) => {
                s.status_warn = false;
                s.status_ok = false;
                s.status = t!("memrw_dump_failed", error = error.to_string()).to_string();
            }
            OneShotPoll::Failed => {
                s.status_warn = false;
                s.status_ok = false;
                s.status = t!(
                    "memrw_dump_failed",
                    error = "background task failed".to_owned()
                )
                .to_string();
            }
        }
    }
    if let Some(mut pending) = s.notepad_job.take() {
        match pending.poll() {
            OneShotPoll::Pending => s.notepad_job = Some(pending),
            OneShotPoll::Ready(Ok(path)) => {
                mem_set_status(s, true, format!("{}: {path}", t!("opened_in_notepad")));
            }
            OneShotPoll::Ready(Err(error)) => {
                mem_set_status(
                    s,
                    false,
                    t!("memrw_notepad_failed", error = error.to_string()).to_string(),
                );
            }
            OneShotPoll::Failed => {
                mem_set_status(
                    s,
                    false,
                    t!("memrw_notepad_failed", error = "background task failed").to_string(),
                );
            }
        }
    }
}

pub(in crate::ui::windows) fn mem_format_hex_dump(
    addr: u64,
    bytes: &[u8],
    line_width: usize,
) -> String {
    use std::fmt::Write as _;
    let line_width = line_width.max(1);
    let rows = bytes.len().div_ceil(line_width);
    let mut out = String::with_capacity(rows * (16 + 2 + line_width * 4 + 1 + 1));
    let mut hex = String::with_capacity(line_width * 3);
    let mut ascii = String::with_capacity(line_width);
    for (row, chunk) in bytes.chunks(line_width).enumerate() {
        let row_addr = addr.wrapping_add((row * line_width) as u64);
        hex.clear();
        ascii.clear();
        for index in 0..line_width {
            if let Some(byte) = chunk.get(index) {
                let _ = write!(hex, "{byte:02X} ");
                ascii.push(if (0x20..0x7F).contains(byte) {
                    *byte as char
                } else {
                    '.'
                });
            } else {
                hex.push_str("   ");
            }
        }
        let _ = writeln!(out, "{row_addr:016X}  {hex} {ascii}");
    }
    out
}

pub(in crate::ui::windows) fn mem_execute_command(app: &mut App, s: &mut MemRwState, pid: u32) {
    let cmd = s.cmd.trim().to_owned();
    if cmd.is_empty() {
        return;
    }
    s.cmd.clear();
    crate::ui::controls::command_history::remember_command(&mut s.cmd_history, &cmd);
    s.cmd_hist_idx = None;
    let lower = cmd.to_ascii_lowercase();
    if lower == ".cls" || lower == "cls" {
        s.output.clear();
        s.output.push_str(&format!("> {cmd}\n"));
        s.output_jump_pending = true;
        s.view = 3;
        return;
    }
    s.output.push_str(&format!("> {cmd}\n"));
    s.output_jump_pending = true;
    if lower == ".help" || lower == "help" || lower == "?" {
        let help = if s.section_mode {
            t!("section_command_help").to_string()
        } else if s.file_mode {
            t!("filerw_command_help").to_string()
        } else {
            t!("memrw_command_help").to_string()
        };
        s.output.push_str(&help);
        if !s.output.ends_with('\n') {
            s.output.push('\n');
        }
        s.view = 3;
        return;
    }
    let parts: Vec<&str> = cmd.split_whitespace().collect();
    let op = parts
        .first()
        .map(|part| part.to_ascii_lowercase())
        .unwrap_or_default();
    if op == ".read" || op == "read" {
        if parts.len() < 3 {
            s.output
                .push_str(&t!("memrw_command_unknown", cmd = cmd).to_string());
            s.output.push('\n');
            s.view = 3;
            return;
        }
        s.addr = parts[1].to_owned();
        s.size = parts[2].to_owned();
        s.view = 0;
        mem_read_action(app, s, pid);
        return;
    }
    let width = match op.as_str() {
        "db" => 1usize,
        "dw" => 2,
        "dd" => 4,
        "dq" => 8,
        _ => {
            s.output
                .push_str(&t!("memrw_command_unknown", cmd = cmd).to_string());
            s.output.push('\n');
            s.view = 3;
            return;
        }
    };
    let Some(addr) = parts.get(1).and_then(|part| parse_mem_u64(part)) else {
        s.output
            .push_str(&t!("memrw_command_unknown", cmd = cmd).to_string());
        s.output.push('\n');
        s.view = 3;
        return;
    };
    let mut size = 0x80usize;
    if let Some(token) = parts.get(2) {
        if let Some(len) = token.strip_prefix('L').or_else(|| token.strip_prefix('l')) {
            let digits = len
                .strip_prefix("0x")
                .or_else(|| len.strip_prefix("0X"))
                .unwrap_or(len);
            if let Ok(parsed) = u64::from_str_radix(digits, 16) {
                size = (parsed as usize).clamp(width, 0x10000);
            }
        }
    }
    size = (size / width).max(1) * width;
    let backend = memory_backend(s, pid);
    let request = crate::application::memory::MemoryBytesReadJobRequest {
        backend,
        addr,
        size,
        wake: s.wake.clone(),
        origin: None,
    };
    let Some(job) = app.execute_user(Ok(request)).submitted_value() else {
        return;
    };
    s.command_job = Some(MemCommandJob {
        job,
        addr,
        width,
        line_width: s.line_width,
    });
    s.status = mem_reading_text(s);
    s.view = 3;
}

pub struct MemDisasmLine {
    pub(crate) address: u64,
    pub(super) addr_text: String,
    pub(super) hex: String,
    pub(super) hex_tokens: Vec<String>,
    pub(super) text: String,
    pub(super) spans: Vec<(String, iced_x86::FormatterTextKind)>,
}

pub(in crate::ui::windows) struct DisasmSpanCollector(Vec<(String, iced_x86::FormatterTextKind)>);

impl iced_x86::FormatterOutput for DisasmSpanCollector {
    fn write(&mut self, text: &str, kind: iced_x86::FormatterTextKind) {
        self.0.push((text.to_owned(), kind));
    }
}

pub(in crate::ui::windows) fn mem_disasm_lines(s: &MemRwState) -> Vec<MemDisasmLine> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};
    if !s.has_data || s.bytes.is_empty() {
        return Vec::new();
    }
    let bitness = if s.bits == 32 { 32 } else { 64 };
    let mut decoder = Decoder::with_ip(bitness, &s.bytes, s.loaded_addr, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    let mut lines = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        let start = instruction.ip();
        let offset = start.wrapping_sub(s.loaded_addr) as usize;
        let end = offset
            .saturating_add(instruction.len() as usize)
            .min(s.bytes.len());
        let hex_tokens: Vec<String> = s.bytes[offset.min(s.bytes.len())..end]
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect();
        let hex = hex_tokens.join(" ");
        let mut collector = DisasmSpanCollector(Vec::new());
        formatter.format(&instruction, &mut collector);
        let text = collector
            .0
            .iter()
            .map(|(text, _)| text.as_str())
            .collect::<String>();
        lines.push(MemDisasmLine {
            address: start,
            addr_text: format!("0x{start:016X}"),
            hex,
            hex_tokens,
            text,
            spans: collector.0,
        });
    }
    lines
}

pub(in crate::ui::windows) fn mem_commit_hex_edits(
    s: &mut MemRwState,
    pid: u32,
) -> Result<usize, AppError> {
    let mut edits: Vec<(usize, u8)> = s.edits.iter().map(|(k, v)| (*k, *v)).collect();
    edits.sort_unstable_by_key(|(offset, _)| *offset);
    let backend = memory_backend(s, pid);
    if let Err(error) = backend.validate() {
        let warn = backend.permission_warn(&error);
        s.status_warn = warn;
        s.status_ok = false;
        s.status = backend.write_failed_text(&error.to_string());
        return Err(error);
    }
    let base = s.loaded_addr;
    let absolute: Vec<(u64, u8)> = edits
        .iter()
        .map(|(offset, value)| (base.wrapping_add(*offset as u64), *value))
        .collect();
    let outcome = backend.write_batch(base, &absolute);
    for address in &outcome.applied {
        let offset = address.wrapping_sub(base);
        let Ok(offset) = usize::try_from(offset) else {
            continue;
        };
        let Some(value) = s.edits.remove(&offset) else {
            continue;
        };
        if let Some(byte) = s.bytes.get_mut(offset) {
            *byte = value;
        }
    }
    let committed = outcome.applied.len();
    if committed > 0 {
        s.data_generation = s.data_generation.wrapping_add(1);
    }
    if outcome.error.is_none() {
        s.undo_stack.clear();
    }
    if let Some(error) = outcome.error {
        let warn = backend.permission_warn(&error);
        s.status_warn = warn;
        s.status_ok = false;
        s.status = backend.write_failed_text(&error.to_string());
        Err(error)
    } else {
        s.status_warn = false;
        s.status_ok = true;
        s.status = t!("memrw_commit_success", count = committed).to_string();
        match backend.mode() {
            MemoryMode::File => log::info!("Committed file hex edits"),
            MemoryMode::Section => log::info!("Committed section hex edits"),
            _ => log::info!("Committed memory hex edits"),
        }
        Ok(committed)
    }
}

pub(in crate::ui::windows) fn mem_paste_as_text(text_mode: bool, alternate: bool) -> bool {
    if alternate { !text_mode } else { text_mode }
}

pub(in crate::ui::windows) fn mem_begin_typing(s: &mut MemRwState) -> Option<usize> {
    let selection_start = s.hex_selection.iter().next();
    if let Some(start) = selection_start {
        s.hex_selection.clear();
        s.hex_anchor = None;
        s.hex_cursor = Some(start);
        s.hex_low_nibble = false;
        Some(start)
    } else {
        s.hex_cursor
    }
}
