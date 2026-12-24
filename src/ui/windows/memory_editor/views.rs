use super::*;

pub(in crate::ui::windows) fn disasm_kind_color(
    kind: iced_x86::FormatterTextKind,
    dark: bool,
    foreground: Color,
) -> Color {
    use iced_x86::FormatterTextKind as K;
    if dark {
        match kind {
            K::Mnemonic | K::Keyword | K::Prefix | K::Decorator => Color::hex(0xC084FC),
            K::Register => Color::hex(0x2DD4BF),
            K::Number | K::SelectorValue => Color::hex(0xFBBF24),
            K::LabelAddress | K::FunctionAddress | K::Function | K::Label | K::Data => {
                Color::hex(0x60A5FA)
            }
            K::Punctuation | K::Operator => Color::hex(0x9CA3AF),
            _ => foreground,
        }
    } else {
        match kind {
            K::Mnemonic | K::Keyword | K::Prefix | K::Decorator => Color::hex(0x7C3AED),
            K::Register => Color::hex(0x0F766E),
            K::Number | K::SelectorValue => Color::hex(0xB45309),
            K::LabelAddress | K::FunctionAddress | K::Function | K::Label | K::Data => {
                Color::hex(0x0B61D6)
            }
            K::Punctuation | K::Operator => Color::hex(0x6B7280),
            _ => foreground,
        }
    }
}

pub(in crate::ui::windows) const DISASM_ADDR_WIDTH: f32 = 150.0;
pub(in crate::ui::windows) const DISASM_BYTES_WIDTH: f32 = 230.0;
pub(in crate::ui::windows) const DISASM_INSTR_WIDTH: f32 = 360.0;
pub(in crate::ui::windows) const DISASM_COL_GAP: f32 = 8.0;
pub(in crate::ui::windows) const DISASM_ROW_HEIGHT: f32 = 20.0;
pub(in crate::ui::windows) const DISASM_BYTES_SLOT: usize = 10;

pub(in crate::ui::windows) fn mem_disasm_view(
    _app: &mut App,
    ui: &mut Ui<'_>,
    s: &mut MemRwState,
    menu_flags: MemMenuFlags,
    action: &mut Option<MemRwAction>,
) -> Response {
    let cache_key = (s.data_generation, s.bits);
    let lines = match s.disasm_cache.take() {
        Some((generation, bits, cached)) if (generation, bits) == cache_key => cached,
        _ => mem_disasm_lines(s),
    };
    let pointer_pos = ui.input().pointer;
    let selection_snapshot = std::mem::take(&mut s.disasm_selection);
    let cursor_snapshot = s.disasm_cursor;
    const DISASM_OVERSCAN_ROWS: usize = 24;
    let total_rows = lines.len();
    let row_h = DISASM_ROW_HEIGHT;
    let (first_row, last_row) = if total_rows == 0 {
        (0, 0)
    } else if let Some((offset, viewport)) = s.disasm_viewport {
        let first_visible = (offset.max(0.0) / row_h).floor() as usize;
        let visible = (viewport.max(0.0) / row_h).ceil() as usize + 1;
        let mut start = first_visible.saturating_sub(DISASM_OVERSCAN_ROWS);
        let mut end = (first_visible + visible + DISASM_OVERSCAN_ROWS).min(total_rows);
        if let Some(cursor) = cursor_snapshot
            && cursor < total_rows
        {
            start = start.min(cursor.saturating_sub(DISASM_OVERSCAN_ROWS));
            end = end.max((cursor + DISASM_OVERSCAN_ROWS + 1).min(total_rows));
        }
        (start, end.max(start))
    } else {
        let start = 0usize;
        let mut end = total_rows.min(128);
        if let Some(cursor) = cursor_snapshot
            && cursor < total_rows
        {
            end = end.max((cursor + DISASM_OVERSCAN_ROWS + 1).min(total_rows));
        }
        (start, end)
    };
    let symbols = std::mem::take(&mut s.symbols);
    let only_data = s.only_data;
    let pointer_row = Cell::new(None::<usize>);
    let accent = ui.theme().accent;
    let foreground = ui.theme().foreground;
    let dark = ui.theme().is_dark();
    let zero_color = ui.theme().muted_foreground;
    let hover_key = ("memrw_disasm_hover", s.dialog_key.clone());
    let hover_prev = ui.local_mut(hover_key.clone(), || None::<usize>, |value| *value);
    // 反汇编行容器是实际接收右键的 Response。
    let open_target = ui.context_menu_target();
    let scroll_cell = Cell::new(None::<Response>);
    let (_, outer_response) = ui
        .column()
        .w_fill()
        .h_fill()
        .bordered()
        .children_with_response(|ui| {
            ui.row()
                .w_fill()
                .h(HEX_ROW_HEIGHT as f32)
                .gap(DISASM_COL_GAP)
                .items_center()
                .px(4.0)
                .children(|ui| {
                    ui.container(Style::row().w(2.0)).children(|_| {});
                    ui.text(t!("address"))
                        .text_sm()
                        .muted()
                        .w(DISASM_ADDR_WIDTH);
                    ui.text(t!("machine_code"))
                        .text_sm()
                        .muted()
                        .w(DISASM_BYTES_WIDTH);
                    ui.text(t!("instruction"))
                        .text_sm()
                        .muted()
                        .w(DISASM_INSTR_WIDTH);
                    ui.text(t!("comment")).text_sm().muted().w_fill();
                });
            ui.separator();
            let (_, scroll_response) =
                ui.scroll()
                    .w_fill()
                    .h_fill()
                    .p(4.0)
                    .children_with_response(|ui| {
                        if lines.is_empty() {
                            if s.read_job.is_some() && !s.has_data {
                                ui.text(mem_reading_text(s)).muted();
                            } else {
                                ui.text(mem_waiting_text(s)).muted();
                            }
                        } else {
                            if first_row > 0 {
                                ui.container(Style::column().w_fill().h(first_row as f32 * row_h))
                                    .children(|_| {});
                            }
                            for (index, line) in lines
                                .iter()
                                .enumerate()
                                .skip(first_row)
                                .take(last_row.saturating_sub(first_row))
                            {
                                let selected = selection_snapshot.contains(&index);
                                let cursor_here = cursor_snapshot == Some(index);
                                let hovered_here = hover_prev == Some(index);
                                let background = if selected {
                                    Some(accent.alpha(0.28))
                                } else if cursor_here {
                                    Some(accent.alpha(0.16))
                                } else if hovered_here {
                                    Some(accent.alpha(0.08))
                                } else {
                                    None
                                };
                                let mut row = ui
                                    .row()
                                    .w_fill()
                                    .h(DISASM_ROW_HEIGHT)
                                    .gap(DISASM_COL_GAP)
                                    .items_center()
                                    .px(4.0);
                                if let Some(color) = background {
                                    row = row.bg(color);
                                }
                                let (_, response) = row.children_with_response(|ui| {
                                    let mut bar = Style::row().w(2.0).h_fill();
                                    if cursor_here {
                                        bar = bar.bg(accent);
                                    }
                                    ui.container(bar).children(|_| {});
                                    ui.container(
                                        Style::row().w(DISASM_ADDR_WIDTH).h_fill().items_center(),
                                    )
                                    .children(|ui| {
                                        if !only_data {
                                            ui.text(&line.addr_text)
                                                .mono()
                                                .text_sm()
                                                .text_color(accent);
                                        }
                                    });
                                    ui.container(
                                        Style::row().w(DISASM_BYTES_WIDTH).h_fill().items_center(),
                                    )
                                    .children(|ui| {
                                        if !only_data {
                                            ui.row().gap(3.0).items_center().children(|ui| {
                                                for token in
                                                    line.hex_tokens.iter().take(DISASM_BYTES_SLOT)
                                                {
                                                    let zero =
                                                        token.bytes().all(|byte| byte == b'0');
                                                    ui.text(token).mono().text_sm().text_color(
                                                        if zero { zero_color } else { foreground },
                                                    );
                                                }
                                                if line.hex_tokens.len() > DISASM_BYTES_SLOT {
                                                    ui.text("…").mono().text_sm().muted();
                                                }
                                            });
                                        }
                                    });
                                    let mut instruction_style =
                                        Style::row().w(DISASM_INSTR_WIDTH).h_fill().items_center();
                                    instruction_style.clip = true;
                                    ui.container(instruction_style).children(|ui| {
                                        ui.row().gap(0.0).items_center().children(|ui| {
                                            for (span, kind) in &line.spans {
                                                if span.is_empty() {
                                                    continue;
                                                }
                                                ui.text(span).mono().text_sm().text_color(
                                                    disasm_kind_color(*kind, dark, foreground),
                                                );
                                            }
                                        });
                                    });
                                    let mut comment_style =
                                        Style::row().w_fill().h_fill().items_center();
                                    comment_style.clip = true;
                                    ui.container(comment_style).children(|ui| {
                                        if let Some(symbol) = symbols.get(&line.address) {
                                            ui.text(format!("; {symbol}")).mono().text_sm().muted();
                                        }
                                    });
                                });
                                // [OpenSysView cpui extension] 用 cpui 的命中结果而不是几何坐标：
                                // 菜单等浮层覆盖在行上时 response.hovered() 为 false，点击不会穿透。
                                let pointer_here = response.hovered();
                                if pointer_here {
                                    pointer_row.set(Some(index));
                                }
                                if pointer_here || open_target == Some(response.id()) {
                                    let (chosen, _) = mem_context_menu(ui, menu_flags, &response);
                                    if chosen.is_some() {
                                        *action = chosen;
                                    }
                                }
                            }
                            if last_row < total_rows {
                                ui.container(
                                    Style::column()
                                        .w_fill()
                                        .h((total_rows - last_row) as f32 * row_h),
                                )
                                .children(|_| {});
                            }
                        }
                    });
            scroll_cell.set(Some(scroll_response));
        });
    let scroll_response = scroll_cell.get().unwrap_or(outer_response);
    s.disasm_selection = selection_snapshot;
    s.symbols = symbols;
    let pointer_row_value = pointer_row.get();
    if hover_prev != pointer_row_value {
        ui.request_repaint();
    }
    ui.local_mut(
        hover_key,
        || None::<usize>,
        |value| {
            *value = pointer_row_value;
        },
    );
    s.disasm_view_rect = Some(scroll_response.rect());
    if let Some(metrics) = ui.scroll_metrics(&scroll_response) {
        s.disasm_viewport = Some((metrics.offset, metrics.viewport));
    }
    let pointer_row = pointer_row_value;
    let pointer_inside = pointer_pos.is_some_and(|(px, py)| {
        let rect = scroll_response.rect();
        px >= rect.x && px <= rect.x + rect.w && py >= rect.y && py <= rect.y + rect.h
    });
    // 反汇编视图的游标和选区同样独立于键盘焦点：点击解析栏/文本视图等区域
    // 只转移焦点，不清空已选指令。
    if (ui.input().pressed || ui.input().secondary) && !ui.context_menu_open() {
        s.disasm_focused = pointer_inside;
    }
    if s.disasm_focused {
        ui.clear_focus();
    }
    if ui.input().pressed && pointer_inside {
        if let Some(row) = pointer_row {
            s.disasm_cursor = Some(row);
            if ui.input().shift {
                if let Some(anchor) = s.disasm_anchor {
                    s.disasm_selection.clear();
                    let (start, end) = if anchor <= row {
                        (anchor, row)
                    } else {
                        (row, anchor)
                    };
                    s.disasm_selection.extend(start..=end);
                }
            } else if ui.input().command {
                if !s.disasm_selection.remove(&row) {
                    s.disasm_selection.insert(row);
                }
                s.disasm_anchor = Some(row);
            } else {
                s.disasm_selection.clear();
                s.disasm_selection.insert(row);
                s.disasm_anchor = Some(row);
            }
        }
    } else if ui.input().down
        && s.disasm_focused
        && let Some(anchor) = s.disasm_anchor
        && let Some(row) = pointer_row
    {
        s.disasm_selection.clear();
        let (start, end) = if anchor <= row {
            (anchor, row)
        } else {
            (row, anchor)
        };
        s.disasm_selection.extend(start..=end);
        s.disasm_cursor = Some(row);
    }
    if ui.input().secondary
        && pointer_inside
        && let Some(row) = pointer_row
    {
        if !s.disasm_selection.contains(&row) {
            s.disasm_selection.clear();
            s.disasm_selection.insert(row);
            s.disasm_anchor = Some(row);
        }
        s.disasm_cursor = Some(row);
    }
    if s.disasm_focused
        && let Some(mut cursor) = s.disasm_cursor
        && !lines.is_empty()
    {
        let count = lines.len();
        let mut next = cursor.min(count - 1);
        if ui.take_key(Key::Up) {
            next = next.saturating_sub(1);
        }
        if ui.take_key(Key::Down) {
            next = (next + 1).min(count - 1);
        }
        if ui.take_key(Key::PageUp) {
            next = next.saturating_sub(20);
        }
        if ui.take_key(Key::PageDown) {
            next = (next + 20).min(count - 1);
        }
        if ui.take_key(Key::Home) {
            next = 0;
        }
        if ui.take_key(Key::End) {
            next = count - 1;
        }
        if next != cursor {
            cursor = next;
            s.disasm_cursor = Some(cursor);
            s.disasm_anchor = Some(cursor);
            s.disasm_selection.clear();
            s.disasm_selection.insert(cursor);
        }
    }
    if s.disasm_cursor != cursor_snapshot
        && let Some(cursor) = s.disasm_cursor
        && let Some((offset, viewport)) = s.disasm_viewport
    {
        let top = cursor as f32 * row_h;
        let bottom = top + row_h;
        let target = if top < offset {
            top
        } else if bottom > offset + viewport {
            (bottom - viewport).max(0.0)
        } else {
            offset
        };
        if (target - offset).abs() > 0.5 {
            ui.set_scroll_offset(&scroll_response, target);
        }
    }
    s.disasm_cache = Some((cache_key.0, cache_key.1, lines));
    scroll_response
}

pub(in crate::ui::windows) fn mem_hex_view(
    _app: &mut App,
    ui: &mut Ui<'_>,
    s: &mut MemRwState,
    gutter: bool,
    menu_flags: MemMenuFlags,
    action: &mut Option<MemRwAction>,
) -> Option<Response> {
    let line_width = s.line_width.clamp(1, 64);
    let unit_width = s.unit_width.clamp(1, 8);
    let units_per_row = line_width.div_ceil(unit_width).max(1);
    let only_data = s.only_data;
    let show_offset = s.show_offset && !only_data;
    let decimal = s.decimal;
    let big_endian = s.big_endian;
    let signed = s.signed;
    let text_mode = s.text_mode;
    const COLUMN_SPACING: f32 = 12.0;
    let unit_col_width = mem_unit_column_width(unit_width, decimal);
    let desired_pitch = (unit_col_width + 2.0).max(20.0);
    let unit_extra = |unit: usize| -> f32 {
        let bytes_end = ((unit + 1) * unit_width).min(line_width);
        if unit + 1 < units_per_row && bytes_end % 8 == 0 {
            HEX_GROUP_GAP
        } else {
            0.0
        }
    };
    let mut headers: Vec<String> = Vec::new();
    let mut widths: Vec<f32> = Vec::new();
    let mut column_kinds: Vec<HexColumnKind> = Vec::new();
    if show_offset {
        headers.push(t!("offset_h").to_string());
        widths.push(160.0 + COLUMN_SPACING);
        column_kinds.push(HexColumnKind::Offset);
        headers.push(String::new());
        widths.push(1.0 + COLUMN_SPACING);
        column_kinds.push(HexColumnKind::Separator);
    }
    for unit in 0..units_per_row {
        headers.push(format!("{:02X}", unit * unit_width));
        widths.push((desired_pitch + unit_extra(unit)).max(16.0));
        column_kinds.push(HexColumnKind::Unit(unit));
    }
    if !only_data {
        if !headers.is_empty() {
            headers.push(String::new());
            widths.push(1.0 + COLUMN_SPACING);
            column_kinds.push(HexColumnKind::Separator);
        }
        headers.push(t!("corresponding_text").to_string());
        widths.push((line_width as f32 * 8.5 + 16.0).max(96.0));
        column_kinds.push(HexColumnKind::Text);
    }
    let columns: Vec<TableColumn> = headers
        .iter()
        .zip(widths.iter())
        .map(|(header, width)| TableColumn::new(header).w(*width))
        .collect();
    let row_count = if s.has_data && s.loaded_size > 0 {
        s.loaded_size.div_ceil(line_width).max(1)
    } else {
        0
    };
    if row_count == 0 {
        ui.column()
            .w_fill()
            .h_fill()
            .items_center()
            .justify_center()
            .children(|ui| {
                if s.read_job.is_some() && !s.has_data {
                    ui.text(mem_reading_text(s)).muted();
                } else {
                    ui.text(mem_waiting_text(s)).muted();
                }
            });
        return None;
    }
    let base = s.loaded_addr;
    let bytes = &s.bytes;
    let edits = &s.edits;
    let size = s.loaded_size;
    let cursor = if s.hex_selection.is_empty() {
        s.hex_cursor
    } else {
        None
    };
    let low_nibble = s.hex_low_nibble;
    let accent = ui.theme().accent;
    let accent_fg = ui.theme().accent_foreground;
    let foreground = ui.theme().foreground;
    let divider_color = ui.theme().border;
    let zero_color = ui.theme().muted_foreground;
    let edit_color = ui.theme().danger;
    let clicked = Cell::new(None::<(usize, bool)>);
    let text_clicked = Cell::new(None::<usize>);
    let pointer_pos = ui.input().pointer;
    let selection_snapshot = s.hex_selection.clone();
    let hovered = Cell::new(None::<(usize, bool)>);
    let text_hovered = Cell::new(None::<usize>);
    // 可交互单元格会截获指针，因此只为当前打开菜单的目标持续声明菜单，避免为每个
    // 单元格重复创建菜单状态。
    let open_target = ui.context_menu_target();
    // Hex bytes have their own byte-level selection; keep cpui's row selection set empty
    // every frame so clicking the row or the text column does not leave a stale row highlight.
    let mut suppressed_row_selection = BTreeSet::new();
    let mut builder = ui
        .table(&columns, row_count)
        .h_fill()
        .row_height(HEX_ROW_HEIGHT)
        .column_gap(0.0)
        .selection(&mut suppressed_row_selection);
    if gutter {
        builder = builder.scrollbar_gutter();
    }
    let table = builder.show(|row, index| {
        let row_start = index * line_width;
        let row_addr = base.wrapping_add(row_start as u64);
        for kind in column_kinds.iter().copied() {
            match kind {
                HexColumnKind::Offset => {
                    row.cell(|ui| {
                        ui.text(format!("0x{row_addr:016X}"))
                            .mono()
                            .text_sm()
                            .text_color(accent);
                    });
                }
                HexColumnKind::Separator => {
                    row.cell(|ui| {
                        ui.container(
                            Style::row()
                                .w(1.0)
                                .h(HEX_ROW_HEIGHT as f32)
                                .bg(divider_color),
                        )
                        .children(|_| {});
                    });
                }
                HexColumnKind::Unit(unit) => {
                    let unit_start = row_start + unit * unit_width;
                    if unit_start >= size {
                        row.text("").text_sm();
                        continue;
                    }
                    let unit_len = unit_width.min(size - unit_start);
                    let (text, edited) = mem_format_unit(
                        bytes, edits, decimal, signed, big_endian, unit_start, unit_len,
                    );
                    let selected =
                        cursor.is_some_and(|c| c >= unit_start && c < unit_start + unit_len);
                    let in_selection = (unit_start..unit_start + unit_len)
                        .any(|index| selection_snapshot.contains(&index));
                    let active_digit = if decimal || text_mode {
                        None
                    } else {
                        cursor.and_then(|c| {
                            if c < unit_start || c >= unit_start + unit_len {
                                None
                            } else {
                                let byte_index =
                                    mem_display_index(big_endian, unit_start, unit_len, c);
                                Some(byte_index * 2 + usize::from(low_nibble))
                            }
                        })
                    };
                    let extra_after = unit_extra(unit);
                    let text_chars: Vec<char> = text.chars().collect();
                    let chars_len = text_chars.len();
                    let all_zero = !text_chars.is_empty() && text_chars.iter().all(|ch| *ch == '0');
                    let first_byte_selected = selection_snapshot
                        .contains(&mem_display_byte(big_endian, unit_start, unit_len, 0));
                    let last_byte_selected = selection_snapshot.contains(&mem_display_byte(
                        big_endian,
                        unit_start,
                        unit_len,
                        unit_len - 1,
                    ));
                    let next_unit = unit + 1;
                    let next_start = row_start + next_unit * unit_width;
                    let next_len = if next_unit < units_per_row && next_start < size {
                        unit_width.min(size - next_start)
                    } else {
                        0
                    };
                    let next_first_selected = next_len > 0
                        && selection_snapshot
                            .contains(&mem_display_byte(big_endian, next_start, next_len, 0));
                    let next_any_selected = next_len > 0
                        && (next_start..next_start + next_len)
                            .any(|index| selection_snapshot.contains(&index));
                    let bridges_next = if decimal {
                        in_selection && next_any_selected
                    } else {
                        last_byte_selected && next_first_selected
                    };
                    let style_width = if bridges_next {
                        desired_pitch + extra_after
                    } else {
                        desired_pitch
                    };
                    let bridge_width = (style_width - desired_pitch).max(0.0);
                    let digit_width = 9.0f32;
                    let pad = ((desired_pitch - chars_len as f32 * digit_width) * 0.5).max(0.0);
                    row.cell(|ui| {
                        let base_bg = if decimal && in_selection {
                            Some(accent.alpha(0.32))
                        } else if selected && selection_snapshot.is_empty() {
                            Some(accent.alpha(0.22))
                        } else {
                            None
                        };
                        let mut style = Style::row()
                            .w(style_width)
                            .h(HEX_ROW_HEIGHT as f32)
                            .items_center();
                        if let Some(bg) = base_bg {
                            style = style.bg(bg);
                        }
                        let response = ui
                            .container(style)
                            .hover(move |style| {
                                if selected {
                                    style
                                } else {
                                    style.bg(accent.alpha(0.10))
                                }
                            })
                            .children_with_response(|ui| {
                                ui.row()
                                    .w(style_width)
                                    .h(HEX_ROW_HEIGHT as f32)
                                    .gap(0.0)
                                    .items_center()
                                    .children(|ui| {
                                        if pad > 0.0 {
                                            let mut spacer =
                                                Style::row().w(pad).h(HEX_ROW_HEIGHT as f32);
                                            if !decimal && first_byte_selected {
                                                spacer = spacer.bg(accent.alpha(0.32));
                                            }
                                            ui.container(spacer).children(|_| {});
                                        }
                                        for (digit_index, ch) in text_chars.iter().enumerate() {
                                            let active = active_digit == Some(digit_index);
                                            let digit_selected = if decimal {
                                                false
                                            } else {
                                                let byte_offset = (digit_index / 2)
                                                    .min(unit_len.saturating_sub(1));
                                                let byte_index = mem_display_byte(
                                                    big_endian,
                                                    unit_start,
                                                    unit_len,
                                                    byte_offset,
                                                );
                                                selection_snapshot.contains(&byte_index)
                                            };
                                            let digit_height =
                                                if digit_selected && !active && !decimal {
                                                    HEX_ROW_HEIGHT as f32
                                                } else {
                                                    14.0
                                                };
                                            let mut digit_style = Style::row()
                                                .w(digit_width)
                                                .h(digit_height)
                                                .items_center()
                                                .justify_center();
                                            if active {
                                                digit_style = digit_style.rounded(2.0).bg(accent);
                                            } else if digit_selected {
                                                digit_style =
                                                    digit_style.rounded(0.0).bg(accent.alpha(0.32));
                                            } else {
                                                digit_style = digit_style.rounded(2.0);
                                            }
                                            let color = if active {
                                                accent_fg
                                            } else if edited {
                                                edit_color
                                            } else if all_zero {
                                                zero_color
                                            } else {
                                                foreground
                                            };
                                            ui.container(digit_style).children(|ui| {
                                                ui.text(ch.to_string())
                                                    .mono()
                                                    .text_sm()
                                                    .text_color(color);
                                            });
                                        }
                                        if pad > 0.0 {
                                            let mut spacer =
                                                Style::row().w(pad).h(HEX_ROW_HEIGHT as f32);
                                            if !decimal && last_byte_selected {
                                                spacer = spacer.bg(accent.alpha(0.32));
                                            }
                                            ui.container(spacer).children(|_| {});
                                        }
                                        if bridge_width > 0.0 && !decimal && last_byte_selected {
                                            ui.container(
                                                Style::row()
                                                    .w(bridge_width)
                                                    .h(HEX_ROW_HEIGHT as f32)
                                                    .bg(accent.alpha(0.32)),
                                            )
                                            .children(|_| {});
                                        }
                                    });
                            })
                            .1;
                        let rect = response.rect();
                        // response.hovered() 由 cpui 按浮层顺序计算，
                        // 菜单覆盖单元格时返回 false，避免菜单点击穿透选区。
                        let pointer_here = response.hovered();
                        if pointer_here && let Some((px, _)) = pointer_pos {
                            let (byte, low) = if decimal {
                                (unit_start, false)
                            } else {
                                let start_x = rect.x + pad;
                                let digit = if chars_len == 0 {
                                    0
                                } else {
                                    (((px - start_x) / digit_width).floor().max(0.0) as usize)
                                        .min(chars_len - 1)
                                };
                                mem_clicked_digit_at(unit_start, unit_len, big_endian, digit)
                            };
                            if response.clicked() {
                                clicked.set(Some((byte, low)));
                            }
                            hovered.set(Some((byte, low)));
                        }
                        if pointer_here || open_target == Some(response.id()) {
                            let (chosen, _) = mem_context_menu(ui, menu_flags, &response);
                            if chosen.is_some() {
                                *action = chosen;
                            }
                        }
                    });
                }
                HexColumnKind::Text => {
                    if only_data {
                        continue;
                    }
                    let mut colors: Vec<(char, bool, bool)> = Vec::with_capacity(line_width);
                    for column in 0..line_width {
                        let index_byte = row_start + column;
                        if index_byte < size {
                            let byte = edits
                                .get(&index_byte)
                                .copied()
                                .or_else(|| bytes.get(index_byte).copied());
                            let edited = edits.contains_key(&index_byte);
                            if let Some(byte) = byte {
                                let ch = if (0x20..0x7F).contains(&byte) {
                                    byte as char
                                } else {
                                    '.'
                                };
                                colors.push((ch, edited, byte == 0));
                            } else {
                                colors.push(('?', false, false));
                            }
                        } else {
                            colors.push((' ', false, false));
                        }
                    }
                    row.cell(|ui| {
                        let (_, response) = ui
                            .container(
                                Style::row()
                                    .w_fill()
                                    .h(HEX_ROW_HEIGHT as f32)
                                    .items_center(),
                            )
                            .children_with_response(|ui| {
                                ui.row().gap(0.0).items_center().children(|ui| {
                                    for (column, (ch, edited, zero)) in colors.iter().enumerate() {
                                        let index_byte = row_start + column;
                                        if index_byte >= size {
                                            break;
                                        }
                                        let selected = cursor == Some(index_byte);
                                        let in_selection = selection_snapshot.contains(&index_byte);
                                        let active = text_mode && selected;
                                        let mut char_style = Style::row()
                                            .w(8.5)
                                            .h(HEX_ROW_HEIGHT as f32)
                                            .items_center()
                                            .justify_center();
                                        if active {
                                            char_style = char_style.bg(accent);
                                        } else if in_selection {
                                            char_style = char_style.bg(accent.alpha(0.32));
                                        } else if selected && selection_snapshot.is_empty() {
                                            char_style = char_style.bg(accent.alpha(0.22));
                                        }
                                        let color = if active {
                                            accent_fg
                                        } else if *edited {
                                            edit_color
                                        } else if *zero {
                                            zero_color
                                        } else {
                                            foreground
                                        };
                                        ui.container(char_style).children(|ui| {
                                            ui.text(ch.to_string())
                                                .mono()
                                                .text_sm()
                                                .text_color(color);
                                        });
                                    }
                                });
                            });
                        let pointer_here = response.hovered();
                        if pointer_here && let Some((px, _)) = pointer_pos {
                            let rect = response.rect();
                            let column = (((px - rect.x).max(0.0) / 8.5).floor() as usize)
                                .min(line_width.saturating_sub(1));
                            let index_byte = row_start + column;
                            if index_byte < size {
                                text_hovered.set(Some(index_byte));
                                if response.clicked() {
                                    text_clicked.set(Some(index_byte));
                                }
                            }
                        }
                        if pointer_here || open_target == Some(response.id()) {
                            let (chosen, _) = mem_context_menu(ui, menu_flags, &response);
                            if chosen.is_some() {
                                *action = chosen;
                            }
                        }
                    });
                }
            }
        }
    });
    if let Some((byte, low)) = clicked.get()
        && s.hex_selection.is_empty()
    {
        s.hex_cursor = Some(byte);
        s.hex_low_nibble = low;
        s.text_mode = false;
    }
    if let Some(byte) = text_clicked.get()
        && s.hex_selection.is_empty()
    {
        s.hex_cursor = Some(byte);
        s.hex_low_nibble = false;
        s.text_mode = true;
    }
    let pointer_target = hovered.get();
    let text_target = text_hovered.get();
    // 选中模式不绘制游标，但仍跟随鼠标最后所在区域记录复制/粘贴格式。
    // 只响应指针真实移动，避免菜单关闭后指针恰好停在底层单元格上时误切换。
    let pointer_key = ("memrw_pointer_prev", s.dialog_key.clone());
    let pointer_moved = ui.local_mut(
        pointer_key,
        || pointer_pos,
        |previous| {
            let moved = *previous != pointer_pos;
            *previous = pointer_pos;
            moved
        },
    );
    if pointer_moved && !s.hex_selection.is_empty() {
        if pointer_target.is_some() {
            s.text_mode = false;
        } else if text_target.is_some() {
            s.text_mode = true;
        }
    }
    if ui.input().pressed {
        if let Some((byte, low)) = pointer_target {
            s.text_mode = false;
            if ui.input().shift {
                let anchor = s.hex_anchor.unwrap_or(byte);
                let selection = mem_visual_selection(s, anchor, byte);
                s.hex_selection = selection;
                s.hex_cursor = None;
                s.hex_low_nibble = false;
            } else if ui.input().command {
                if !s.hex_selection.remove(&byte) {
                    s.hex_selection.insert(byte);
                }
                s.hex_anchor = Some(byte);
                if s.hex_selection.is_empty() {
                    s.hex_cursor = Some(byte);
                    s.hex_low_nibble = low;
                } else {
                    s.hex_cursor = None;
                    s.hex_low_nibble = false;
                }
            } else {
                s.hex_selection.clear();
                s.hex_cursor = Some(byte);
                s.hex_low_nibble = low;
                s.hex_anchor = Some(byte);
            }
        } else if let Some(byte) = text_target {
            s.text_mode = true;
            if ui.input().shift {
                let anchor = s.hex_anchor.unwrap_or(byte);
                s.hex_selection.clear();
                let (start, end) = if anchor <= byte {
                    (anchor, byte)
                } else {
                    (byte, anchor)
                };
                s.hex_selection.extend(start..=end);
                s.hex_cursor = None;
                s.hex_low_nibble = false;
            } else if ui.input().command {
                if !s.hex_selection.remove(&byte) {
                    s.hex_selection.insert(byte);
                }
                s.hex_anchor = Some(byte);
                if s.hex_selection.is_empty() {
                    s.hex_cursor = Some(byte);
                } else {
                    s.hex_cursor = None;
                }
                s.hex_low_nibble = false;
            } else {
                s.hex_selection.clear();
                s.hex_cursor = Some(byte);
                s.hex_low_nibble = false;
                s.hex_anchor = Some(byte);
            }
        }
    } else if ui.input().down
        && !ui.input().command
        && let Some(anchor) = s.hex_anchor
    {
        if let Some((byte, _low)) = pointer_target {
            if byte != anchor || !s.hex_selection.is_empty() {
                let selection = mem_visual_selection(s, anchor, byte);
                s.hex_selection = selection;
                // 选中模式不保留游标；输入/粘贴以选区起点为准。
                s.hex_cursor = None;
                s.hex_low_nibble = false;
                s.text_mode = false;
            }
        } else if let Some(byte) = text_target {
            if byte != anchor || !s.hex_selection.is_empty() {
                s.hex_selection.clear();
                let (start, end) = if anchor <= byte {
                    (anchor, byte)
                } else {
                    (byte, anchor)
                };
                s.hex_selection.extend(start..=end);
                s.hex_cursor = None;
                s.hex_low_nibble = false;
                s.text_mode = true;
            }
        }
    }
    if ui.input().secondary {
        if let Some((byte, _)) = pointer_target {
            if !s.hex_selection.contains(&byte) {
                s.hex_selection.clear();
                s.hex_selection.insert(byte);
                s.hex_anchor = Some(byte);
            }
            s.hex_cursor = None;
            s.hex_low_nibble = false;
            s.text_mode = false;
        } else if let Some(byte) = text_target {
            if !s.hex_selection.contains(&byte) {
                s.hex_selection.clear();
                s.hex_selection.insert(byte);
                s.hex_anchor = Some(byte);
            }
            s.hex_cursor = None;
            s.hex_low_nibble = false;
            s.text_mode = true;
        }
    }
    let response = table.response();
    s.hex_view_rect = Some(response.rect());
    Some(response)
}
