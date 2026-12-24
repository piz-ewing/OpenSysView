use super::*;

fn mem_paste_shortcut(shift: bool) -> Shortcut {
    let shortcut = Shortcut::command('v');
    if shift { shortcut.shift() } else { shortcut }
}

fn mem_paste_shortcut_pressed(ui: &Ui<'_>) -> bool {
    ui.input().shortcuts.contains(&mem_paste_shortcut(false))
        || ui.input().shortcuts.contains(&mem_paste_shortcut(true))
        || ui
            .input()
            .shortcuts
            .contains(&Shortcut::new(Key::Insert).shift())
}

pub(in crate::ui::windows) fn mem_hex_handle_input(
    _app: &mut App,
    ui: &mut Ui<'_>,
    s: &mut MemRwState,
    pid: u32,
) {
    if s.view != 0 {
        s.hex_focused = false;
        return;
    }
    // 游标/选区属于 hex 编辑器状态而不是焦点状态：点击解析栏或其他控件时
    // 只转移键盘焦点，不清空游标和解析内容。
    if (ui.input().pressed || ui.input().secondary) && !ui.context_menu_open() {
        let in_hex = s.hex_view_rect.is_some_and(|rect| {
            let Some((x, y)) = ui.input().pointer else {
                return false;
            };
            x >= rect.x && x <= rect.x + rect.w && y >= rect.y && y <= rect.y + rect.h
        });
        if in_hex {
            s.hex_focused = true;
        } else if s.hex_view_rect.is_some() {
            s.hex_focused = false;
        }
    }
    if !s.hex_focused {
        return;
    }
    let active = s.hex_cursor.is_some() || !s.hex_selection.is_empty();
    if !active {
        return;
    }
    ui.clear_focus();
    if ui.take_key(Key::Escape) {
        s.hex_cursor = None;
        s.hex_selection.clear();
        s.hex_anchor = None;
        s.text_mode = false;
        return;
    }
    if ui.take_key(Key::Enter) {
        if !s.edits.is_empty() {
            log::info!("Commit editor edits");
            if let Err(error) = mem_commit_hex_edits(s, pid) {
                log::error!("Commit editor edits failed: {error}");
            }
        }
        return;
    }
    let size = s.loaded_size;
    let selection_start = if s.hex_selection.is_empty() {
        None
    } else {
        s.hex_selection.iter().next()
    };
    let from_selection = s.hex_cursor.is_none() && selection_start.is_some();
    let left = ui.take_key(Key::Left);
    let right = ui.take_key(Key::Right);
    let up = ui.take_key(Key::Up);
    let down = ui.take_key(Key::Down);
    if let Some(mut cursor) = s.hex_cursor.or(selection_start) {
        if left || right || up || down {
            s.hex_selection.clear();
            s.hex_anchor = None;
            s.hex_cursor = Some(cursor);
            if from_selection {
                s.hex_low_nibble = false;
            }
        }
        if s.text_mode {
            if left {
                cursor = cursor.saturating_sub(1);
                s.hex_cursor = Some(cursor);
            }
            if right {
                cursor = (cursor + 1).min(size.saturating_sub(1));
                s.hex_cursor = Some(cursor);
            }
            if up {
                cursor = cursor.saturating_sub(s.line_width.max(1));
                s.hex_cursor = Some(cursor);
            }
            if down {
                cursor = (cursor + s.line_width.max(1)).min(size.saturating_sub(1));
                s.hex_cursor = Some(cursor);
            }
            s.hex_low_nibble = false;
        } else {
            if left {
                if let Some((byte, low)) = mem_prev_display_digit(s, cursor, s.hex_low_nibble) {
                    s.hex_cursor = Some(byte);
                    s.hex_low_nibble = low;
                }
            }
            if right {
                if let Some((byte, low)) = mem_next_display_digit(s, cursor, s.hex_low_nibble) {
                    s.hex_cursor = Some(byte);
                    s.hex_low_nibble = low;
                }
            }
            if up {
                cursor = cursor.saturating_sub(s.line_width.max(1));
                s.hex_cursor = Some(cursor);
            }
            if down {
                cursor = (cursor + s.line_width.max(1)).min(size.saturating_sub(1));
                s.hex_cursor = Some(cursor);
            }
        }
    }
    if ui.take_key(Key::Delete) {
        return;
    }
    if ui.take_key(Key::Backspace) {
        if s.text_mode
            && let Some(cursor) = s.hex_cursor
        {
            s.hex_cursor = Some(cursor.saturating_sub(1));
            s.hex_low_nibble = false;
        }
        return;
    }
    // 粘贴文本由动作管线处理；先取走 CPUI 注入的粘贴文本，避免再当键入处理。
    if ui.take_pasted_text().is_some() {
        return;
    }
    let text = ui.input().text.clone();
    if s.text_mode {
        let typed: Vec<char> = text
            .chars()
            .filter(|ch| (0x20..=0x7E).contains(&(*ch as u32)))
            .collect();
        if typed.is_empty() {
            return;
        }
        if mem_begin_typing(s).is_none() {
            return;
        }
        let mut changes: Vec<(usize, Option<u8>)> = Vec::new();
        for ch in typed {
            let Some(cursor) = s.hex_cursor else {
                break;
            };
            if cursor >= size {
                break;
            }
            let original = s.bytes.get(cursor).copied().unwrap_or(0);
            let previous = s.edits.get(&cursor).copied();
            let value = ch as u8;
            if value == original {
                s.edits.remove(&cursor);
            } else {
                s.edits.insert(cursor, value);
            }
            if s.edits.get(&cursor).copied() != previous {
                changes.push((cursor, previous));
            }
            if cursor + 1 < size {
                s.hex_cursor = Some(cursor + 1);
            } else {
                break;
            }
        }
        if !changes.is_empty() {
            s.undo_stack.push(changes);
            mem_sync_edit_status(s);
        }
        return;
    }
    if s.decimal {
        return;
    }
    let digits: Vec<u8> = text
        .chars()
        .filter_map(|ch| ch.to_digit(16).map(|digit| digit as u8))
        .collect();
    if digits.is_empty() {
        return;
    }
    if mem_begin_typing(s).is_none() {
        return;
    }
    let mut changes: Vec<(usize, Option<u8>)> = Vec::new();
    for digit in digits {
        let Some(cursor) = s.hex_cursor else {
            break;
        };
        if cursor >= size {
            break;
        }
        let original = s.bytes.get(cursor).copied().unwrap_or(0);
        let current = s.edits.get(&cursor).copied().unwrap_or(original);
        let previous = s.edits.get(&cursor).copied();
        let value = if s.hex_low_nibble {
            (current & 0xF0) | digit
        } else {
            (digit << 4) | (current & 0x0F)
        };
        if value == original {
            s.edits.remove(&cursor);
        } else {
            s.edits.insert(cursor, value);
        }
        if s.edits.get(&cursor).copied() != previous {
            changes.push((cursor, previous));
        }
        if s.hex_low_nibble {
            if let Some((byte, low)) = mem_next_display_digit(s, cursor, true) {
                s.hex_cursor = Some(byte);
                s.hex_low_nibble = low;
            } else {
                s.hex_low_nibble = false;
            }
        } else {
            s.hex_low_nibble = true;
        }
    }
    if !changes.is_empty() {
        s.undo_stack.push(changes);
        mem_sync_edit_status(s);
    }
}

/// 控件特有的编辑快捷键：仅用于 Ctrl+C/V/Z/A 这类标准编辑动作。
/// 是否生效以同一份 `mem_menu_spec` 的 `enabled` 为准，调用位置排在通用菜单快捷键分发之后。
pub(in crate::ui::windows) fn mem_edit_shortcut_action(
    ui: &Ui<'_>,
    s: &MemRwState,
) -> Option<MemRwAction> {
    if ui.context_menu_open() || ui.input().shortcuts.is_empty() {
        return None;
    }
    let spec = mem_menu_spec(MemMenuFlags::from_state(s));
    if s.view == 0
        && s.has_data
        && !s.undo_stack.is_empty()
        && ui.shortcut_pressed(Shortcut::command('z'))
        && spec.is_enabled(&MemRwAction::Undo)
    {
        return Some(MemRwAction::Undo);
    }
    match s.view {
        0 if s.hex_focused => {
            if ui.shortcut_pressed(Shortcut::command('a'))
                && spec.is_enabled(&MemRwAction::SelectAll)
            {
                return Some(MemRwAction::SelectAll);
            }
            if mem_paste_shortcut_pressed(ui) {
                let alternate = if ui.shortcut_pressed(mem_paste_shortcut(true)) {
                    Some(true)
                } else if ui.shortcut_pressed(mem_paste_shortcut(false))
                    || ui.shortcut_pressed(Shortcut::new(Key::Insert).shift())
                {
                    Some(false)
                } else {
                    None
                };
                if let Some(alternate) = alternate {
                    let action = if mem_paste_as_text(s.text_mode, alternate) {
                        MemRwAction::PasteText
                    } else {
                        MemRwAction::PasteHex
                    };
                    if spec.is_enabled(&action) {
                        return Some(action);
                    }
                }
            }
            if ui.shortcut_pressed(Shortcut::command('c')) && spec.is_enabled(&MemRwAction::Copy) {
                return Some(MemRwAction::Copy);
            }
        }
        1 if s.disasm_focused => {
            if ui.shortcut_pressed(Shortcut::command('a'))
                && spec.is_enabled(&MemRwAction::SelectAll)
                && !mem_disasm_lines(s).is_empty()
            {
                return Some(MemRwAction::SelectAll);
            }
            if ui.shortcut_pressed(Shortcut::command('c')) && spec.is_enabled(&MemRwAction::Copy) {
                return Some(MemRwAction::Copy);
            }
        }
        _ => {}
    }
    None
}
