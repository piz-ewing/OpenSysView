use super::*;

pub(in crate::ui::windows) fn mem_inspector_row(ui: &mut Ui<'_>, label: &str, value: &str) {
    ui.row().w_fill().gap(4.0).items_center().children(|ui| {
        ui.text(label).text_sm().muted().w(58.0);
        ui.text(value)
            .mono()
            .text_sm()
            .w_fill()
            .truncate()
            .selectable();
    });
}

pub(in crate::ui::windows) fn mem_inspector_clean_chars(
    chars: impl Iterator<Item = char>,
    limit: usize,
) -> String {
    let mut out = String::new();
    for ch in chars.take(limit) {
        out.push(if ch.is_control() { '.' } else { ch });
    }
    if out.is_empty() { "-".into() } else { out }
}

pub(in crate::ui::windows) fn mem_inspector_float32(value: f32) -> String {
    if value.is_finite() {
        let text = format!("{value:.6}");
        let trimmed = text.trim_end_matches('0').trim_end_matches('.');
        if trimmed.is_empty() || trimmed == "-" {
            "0".into()
        } else {
            trimmed.into()
        }
    } else {
        value.to_string()
    }
}

pub(in crate::ui::windows) fn mem_inspector_float64(value: f64) -> String {
    if value.is_finite() {
        let text = format!("{value:.10}");
        let trimmed = text.trim_end_matches('0').trim_end_matches('.');
        if trimmed.is_empty() || trimmed == "-" {
            "0".into()
        } else {
            trimmed.into()
        }
    } else {
        value.to_string()
    }
}

pub(in crate::ui::windows) fn mem_data_inspector_pane(ui: &mut Ui<'_>, s: &MemRwState) {
    ui.column()
        .w(220.0)
        .h_fill()
        .bordered()
        .p(6.0)
        .gap(2.0)
        .children(|ui| {
            ui.text(t!("data_inspector")).text_sm().font_semibold();
            ui.separator();
            let offset = s
                .hex_cursor
                .or_else(|| s.hex_selection.iter().next())
                .filter(|offset| *offset < s.loaded_size);
            let Some(offset) = offset else {
                ui.text(t!("data_inspector_hint")).text_sm().muted();
                return;
            };
            let read_le = |offset: usize, len: usize| -> Option<u64> {
                let end = offset.checked_add(len)?;
                if end > s.loaded_size {
                    return None;
                }
                let mut value = 0u64;
                for index in 0..len {
                    let index = offset + index;
                    let byte = s
                        .edits
                        .get(&index)
                        .copied()
                        .or_else(|| s.bytes.get(index).copied())
                        .unwrap_or(0);
                    value |= (byte as u64) << ((index - offset) * 8);
                }
                Some(value)
            };
            let signed = |value: u64, bits: u32| -> i64 {
                if bits >= 64 {
                    value as i64
                } else {
                    let sign = 1u64 << (bits - 1);
                    if value & sign != 0 {
                        value as i64 - (1i64 << bits)
                    } else {
                        value as i64
                    }
                }
            };
            let address = s.loaded_addr.wrapping_add(offset as u64);
            ui.scroll().w_fill().h_fill().children(|ui| {
                mem_inspector_row(
                    ui,
                    t!("data_inspector_offset").to_string().as_str(),
                    &format!("0x{address:X}"),
                );
                for (label, len, bits) in [
                    ("u8", 1usize, 8u32),
                    ("i8", 1, 8),
                    ("u16", 2, 16),
                    ("i16", 2, 16),
                    ("u32", 4, 32),
                    ("i32", 4, 32),
                    ("u64", 8, 64),
                ] {
                    let value = read_le(offset, len)
                        .map(|value| {
                            if label.starts_with('i') {
                                signed(value, bits).to_string()
                            } else {
                                value.to_string()
                            }
                        })
                        .unwrap_or_else(|| "-".into());
                    mem_inspector_row(ui, label, &value);
                }
                let f32_text = read_le(offset, 4)
                    .map(|value| mem_inspector_float32(f32::from_bits(value as u32)))
                    .unwrap_or_else(|| "-".into());
                mem_inspector_row(ui, "f32", &f32_text);
                let f64_text = read_le(offset, 8)
                    .map(|value| mem_inspector_float64(f64::from_bits(value)))
                    .unwrap_or_else(|| "-".into());
                mem_inspector_row(ui, "f64", &f64_text);
                let pointer_len = if s.bits == 32 { 4 } else { 8 };
                let pointer_text = read_le(offset, pointer_len)
                    .map(|value| format!("0x{value:X}"))
                    .unwrap_or_else(|| "-".into());
                mem_inspector_row(ui, "Pointer", &pointer_text);
                let mut utf8_bytes = Vec::new();
                for index in 0..32usize {
                    if offset + index >= s.loaded_size {
                        break;
                    }
                    let byte = s
                        .edits
                        .get(&(offset + index))
                        .copied()
                        .or_else(|| s.bytes.get(offset + index).copied())
                        .unwrap_or(0);
                    if byte == 0 {
                        break;
                    }
                    utf8_bytes.push(byte);
                }
                let utf8_text =
                    mem_inspector_clean_chars(String::from_utf8_lossy(&utf8_bytes).chars(), 24);
                mem_inspector_row(ui, "UTF-8", &utf8_text);
                let mut utf16 = Vec::new();
                for pair in 0..32usize {
                    let index = offset + pair * 2;
                    if index + 1 >= s.loaded_size {
                        break;
                    }
                    let lo = s
                        .edits
                        .get(&index)
                        .copied()
                        .or_else(|| s.bytes.get(index).copied())
                        .unwrap_or(0);
                    let hi = s
                        .edits
                        .get(&(index + 1))
                        .copied()
                        .or_else(|| s.bytes.get(index + 1).copied())
                        .unwrap_or(0);
                    let unit = u16::from_le_bytes([lo, hi]);
                    if unit == 0 {
                        break;
                    }
                    utf16.push(unit);
                }
                let utf16_text = mem_inspector_clean_chars(
                    char::decode_utf16(utf16).map(|item| item.unwrap_or('\u{FFFD}')),
                    24,
                );
                mem_inspector_row(ui, "UTF-16", &utf16_text);
            });
        });
}

#[derive(Clone, Copy)]
pub(in crate::ui::windows) struct MemMenuFlags {
    view: usize,
    file_mode: bool,
    physical_mode: bool,
    can_copy: bool,
    can_copy_as: bool,
    can_paste: bool,
    can_edit: bool,
    has_edits: bool,
    has_undo: bool,
    has_selection_edits: bool,
    can_select_all: bool,
    can_open_notepad: bool,
    can_load_symbols: bool,
    mem_encoding: usize,
    decimal: bool,
    signed: bool,
    only_data: bool,
    show_offset: bool,
    text_mode: bool,
    unit_width: usize,
    line_width: usize,
    big_endian: bool,
}

impl MemMenuFlags {
    pub(in crate::ui::windows) fn from_state(s: &MemRwState) -> Self {
        let has_data = s.has_data && s.loaded_size > 0;
        let has_target = !s.hex_selection.is_empty() || s.hex_cursor.is_some();
        let can_copy = match s.view {
            0 => has_target,
            1 => !s.disasm_selection.is_empty(),
            2 => has_data,
            3 => !s.output.is_empty(),
            _ => false,
        };
        Self {
            view: s.view,
            file_mode: rw_is_offset_mode(s),
            physical_mode: s.physical_mode,
            can_copy,
            can_copy_as: s.view == 0 && has_data && has_target,
            can_paste: s.view == 0 && has_data && has_target,
            can_edit: s.view == 0 && has_data,
            has_edits: !s.edits.is_empty(),
            has_undo: !s.undo_stack.is_empty(),
            has_selection_edits: s
                .hex_selection
                .iter()
                .any(|index| s.edits.contains_key(&index)),
            can_select_all: has_data && matches!(s.view, 0 | 1),
            can_open_notepad: s.has_data && !s.bytes.is_empty(),
            can_load_symbols: has_data && !s.symbols_loading,
            mem_encoding: s.mem_encoding,
            decimal: s.decimal,
            signed: s.signed,
            only_data: s.only_data,
            show_offset: s.show_offset,
            text_mode: s.text_mode,
            unit_width: s.unit_width,
            line_width: s.line_width,
            big_endian: s.big_endian,
        }
    }
}

pub(in crate::ui::windows) fn mem_menu_spec(flags: MemMenuFlags) -> menu::MenuSpec<MemRwAction> {
    use menu::{MenuEntry, MenuItemSpec, MenuSpec};

    let mut entries = Vec::new();
    entries.push(MenuEntry::Item(
        MenuItemSpec::new(MemRwAction::Refresh, t!("refresh").to_string())
            .shortcut(Shortcut::new(Key::F5)),
    ));
    entries.push(MenuEntry::Item(
        MenuItemSpec::new(MemRwAction::Copy, t!("copy").to_string())
            .hint(Shortcut::command('c'))
            .enabled(flags.can_copy),
    ));
    if flags.view == 0 {
        let copy_as = [
            ("copy_as_hex_spaced", MemCopyFormat::HexSpaced),
            ("copy_as_hex_contiguous", MemCopyFormat::HexContiguous),
            ("copy_as_c_array", MemCopyFormat::CArray),
            ("copy_as_decimal", MemCopyFormat::Decimal),
            ("copy_as_text", MemCopyFormat::Text),
        ]
        .into_iter()
        .map(|(label_key, format)| {
            MenuEntry::Item(MenuItemSpec::new(
                MemRwAction::CopyAs(format),
                t!(label_key).to_string(),
            ))
        })
        .collect();
        entries.push(MenuEntry::Submenu {
            label: t!("copy_as").to_string(),
            icon: None,
            enabled: flags.can_copy_as,
            entries: copy_as,
        });
        let (text_paste_shortcut, hex_paste_shortcut) = if flags.text_mode {
            (Shortcut::command('v'), Shortcut::command('v').shift())
        } else {
            (Shortcut::command('v').shift(), Shortcut::command('v'))
        };
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(MemRwAction::PasteText, t!("paste_text").to_string())
                .hint(text_paste_shortcut)
                .enabled(flags.can_paste),
        ));
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(MemRwAction::PasteHex, t!("paste_hex").to_string())
                .hint(hex_paste_shortcut)
                .enabled(flags.can_paste),
        ));
    }

    let mut editor_ops = vec![
        MenuEntry::Item(
            MenuItemSpec::new(MemRwAction::Undo, t!("memrw_undo").to_string())
                .hint(Shortcut::command('z'))
                .enabled(flags.has_undo),
        ),
        MenuEntry::Separator,
        MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::CommitEdits,
                t!("memrw_commit_edits").to_string(),
            )
            .enabled(flags.has_edits),
        ),
        MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::DiscardEdits,
                t!("memrw_discard_edits").to_string(),
            )
            .enabled(flags.has_edits),
        ),
        MenuEntry::Separator,
        MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::RestoreSelection,
                t!("memrw_restore_selected").to_string(),
            )
            .enabled(flags.has_selection_edits),
        ),
    ];
    if flags.view == 0 {
        editor_ops.push(MenuEntry::Separator);
        for (label, width) in [
            ("m_1_byte", 1usize),
            ("m_2_bytes", 2),
            ("m_4_bytes", 4),
            ("m_8_bytes", 8),
        ] {
            editor_ops.push(MenuEntry::Item(
                MenuItemSpec::new(MemRwAction::UnitWidth(width), t!(label).to_string())
                    .checked(Some(flags.unit_width == width)),
            ));
        }
        editor_ops.push(MenuEntry::Separator);
        for (label, width) in [
            ("line_width_16_bytes", 16usize),
            ("line_width_32_bytes", 32),
            ("line_width_64_bytes", 64),
        ] {
            editor_ops.push(MenuEntry::Item(
                MenuItemSpec::new(MemRwAction::LineWidth(width), t!(label).to_string())
                    .checked(Some(flags.line_width == width)),
            ));
        }
        editor_ops.push(MenuEntry::Separator);
        editor_ops.push(MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::BigEndian(false),
                t!("little_endian_mode").to_string(),
            )
            .checked(Some(!flags.big_endian)),
        ));
        editor_ops.push(MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::BigEndian(true),
                t!("big_endian_mode").to_string(),
            )
            .checked(Some(flags.big_endian)),
        ));
    }
    entries.push(MenuEntry::Submenu {
        label: t!("editor_operations").to_string(),
        icon: None,
        enabled: flags.can_edit,
        entries: editor_ops,
    });

    if matches!(flags.view, 0 | 2) {
        let encodings = (0..5usize)
            .map(|index| {
                MenuEntry::Item(
                    MenuItemSpec::new(MemRwAction::Encoding(index), mem_encoding_label(index))
                        .checked(Some(flags.mem_encoding == index)),
                )
            })
            .collect();
        entries.push(MenuEntry::Submenu {
            label: t!("encoding_settings").to_string(),
            icon: None,
            enabled: true,
            entries: encodings,
        });
    }
    if flags.view == 0 {
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(MemRwAction::Decimal(false), t!("hexadecimal").to_string())
                .checked(Some(!flags.decimal)),
        ));
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(MemRwAction::Decimal(true), t!("decimal").to_string())
                .checked(Some(flags.decimal)),
        ));
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::Signed(false),
                t!("unsigned_integer").to_string(),
            )
            .checked(Some(!flags.signed)),
        ));
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(MemRwAction::Signed(true), t!("signed_integer").to_string())
                .checked(Some(flags.signed)),
        ));
    }
    if matches!(flags.view, 0 | 1) {
        entries.push(MenuEntry::Separator);
        if flags.view == 1 && !flags.file_mode && !flags.physical_mode {
            entries.push(MenuEntry::Item(
                MenuItemSpec::new(MemRwAction::LoadSymbols, t!("load_symbols").to_string())
                    .enabled(flags.can_load_symbols),
            ));
        }
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::ToggleOnlyData,
                t!("only_show_data").to_string(),
            )
            .checked(Some(flags.only_data)),
        ));
        if flags.view == 0 {
            entries.push(MenuEntry::Item(
                MenuItemSpec::new(
                    MemRwAction::ToggleShowOffset,
                    t!("show_offset_address").to_string(),
                )
                .checked(Some(flags.show_offset)),
            ));
        }
    }
    if matches!(flags.view, 0 | 1 | 2) {
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(
                MemRwAction::OpenNotepad,
                t!("open_in_notepad_n").to_string(),
            )
            .enabled(flags.can_open_notepad),
        ));
    }
    if matches!(flags.view, 0 | 1) {
        entries.push(MenuEntry::Separator);
        entries.push(MenuEntry::Item(
            MenuItemSpec::new(MemRwAction::SelectAll, t!("select_all_data").to_string())
                .hint(Shortcut::command('a'))
                .enabled(flags.can_select_all),
        ));
    }
    MenuSpec { entries }
}

pub(in crate::ui::windows) fn mem_context_menu(
    ui: &mut Ui<'_>,
    flags: MemMenuFlags,
    response: &Response,
) -> (Option<MemRwAction>, bool) {
    menu::context_menu_spec_lazy_open(ui, response, || mem_menu_spec(flags))
}

pub(in crate::ui::windows) fn mem_show_context_menu(
    ui: &mut Ui<'_>,
    s: &MemRwState,
    response: &Response,
    action: &mut Option<MemRwAction>,
) -> bool {
    let flags = MemMenuFlags::from_state(s);
    let (chosen, open) = mem_context_menu(ui, flags, response);
    if chosen.is_some() {
        *action = chosen;
    }
    open
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::controls::menu::MenuItemSpec;

    fn find<'a>(
        entries: &'a [menu::MenuEntry<MemRwAction>],
        action: MemRwAction,
    ) -> Option<&'a MenuItemSpec<MemRwAction>> {
        for entry in entries {
            match entry {
                menu::MenuEntry::Item(item) if item.action == action => return Some(item),
                menu::MenuEntry::Submenu { entries, .. } => {
                    if let Some(found) = find(entries, action) {
                        return Some(found);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn enabled(spec: &menu::MenuSpec<MemRwAction>, action: MemRwAction) -> bool {
        find(&spec.entries, action).is_some_and(|item| item.enabled)
    }

    #[test]
    fn paste_and_copy_require_active_target_only_when_expected() {
        let mut state = MemRwState::default();
        state.view = 0;
        state.has_data = true;
        state.loaded_size = 16;
        state.bytes = vec![0; 16];
        let spec = mem_menu_spec(MemMenuFlags::from_state(&state));
        assert!(enabled(&spec, MemRwAction::SelectAll));
        assert!(!enabled(&spec, MemRwAction::Copy));
        assert!(!enabled(&spec, MemRwAction::PasteText));
        assert!(!enabled(&spec, MemRwAction::PasteHex));

        state.hex_cursor = Some(0);
        let spec = mem_menu_spec(MemMenuFlags::from_state(&state));
        assert!(enabled(&spec, MemRwAction::Copy));
        assert!(enabled(&spec, MemRwAction::PasteText));
        assert!(enabled(&spec, MemRwAction::PasteHex));
    }

    #[test]
    fn edit_shortcuts_are_hints_and_refresh_is_menu_accelerator() {
        let mut state = MemRwState::default();
        state.view = 0;
        state.has_data = true;
        state.loaded_size = 8;
        state.bytes = vec![0; 8];
        state.hex_cursor = Some(0);
        state.undo_stack.push(Vec::new());
        let spec = mem_menu_spec(MemMenuFlags::from_state(&state));
        let refresh = find(&spec.entries, MemRwAction::Refresh).expect("refresh");
        assert_eq!(refresh.shortcut, Some(Shortcut::new(Key::F5)));
        let copy = find(&spec.entries, MemRwAction::Copy).expect("copy");
        assert_eq!(copy.shortcut, None);
        assert_eq!(copy.hint, Some(Shortcut::command('c')));
        assert!(enabled(&spec, MemRwAction::Undo));
    }

    #[test]
    fn memory_backend_follows_shared_view_physical_toggle() {
        let mut state = MemRwState::default();
        assert_eq!(
            super::memory_backend(&state, 4).mode(),
            crate::windows::memory::memory_backend::MemoryMode::System
        );
        state.physical_mode = true;
        assert_eq!(
            super::memory_backend(&state, 4).mode(),
            crate::windows::memory::memory_backend::MemoryMode::Physical
        );
        state.physical_mode = false;
        state.kernel_address = true;
        assert_eq!(
            super::memory_backend(&state, 0).mode(),
            crate::windows::memory::memory_backend::MemoryMode::System
        );
    }

    #[test]
    fn checked_items_render_as_native_toggle_state() {
        let mut state = MemRwState::default();
        state.view = 0;
        state.has_data = true;
        state.loaded_size = 8;
        state.bytes = vec![0; 8];
        state.decimal = true;
        let spec = mem_menu_spec(MemMenuFlags::from_state(&state));
        assert_eq!(
            find(&spec.entries, MemRwAction::Decimal(true)).and_then(|item| item.checked),
            Some(true)
        );
        assert_eq!(
            find(&spec.entries, MemRwAction::Decimal(false)).and_then(|item| item.checked),
            Some(false)
        );
    }
}
