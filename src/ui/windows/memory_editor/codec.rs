use super::*;

pub(in crate::ui::windows) fn parse_mem_u64(text: &str) -> Option<u64> {
    let text = text.trim();
    let (digits, radix) =
        if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (hex, 16)
        } else {
            (text, 10)
        };
    if digits.is_empty() {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

pub(in crate::ui::windows) fn parse_mem_write_data(input: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    for token in input.split(|ch: char| ch.is_whitespace() || ch == '/') {
        if token.is_empty() {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        let mut handled = false;
        for width in [1usize, 2, 4, 8] {
            let prefix = format!("u{width}(");
            if lower.starts_with(&prefix) && token.ends_with(')') {
                let inner = &token[prefix.len()..token.len() - 1];
                let value = parse_mem_u64(inner)
                    .ok_or_else(|| format!("invalid u{width} value: {inner}"))?;
                let raw = value.to_le_bytes();
                let max = match width {
                    1 => u8::MAX as u128,
                    2 => u16::MAX as u128,
                    4 => u32::MAX as u128,
                    _ => u64::MAX as u128,
                };
                if (value as u128) > max || (width < 8 && value >= (1u64 << (width * 8))) {
                    return Err(format!("value out of range for u{width}: {inner}"));
                }
                bytes.extend_from_slice(&raw[..width]);
                handled = true;
                break;
            }
        }
        if handled {
            continue;
        }
        let hex = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .unwrap_or(token);
        if hex.is_empty() || hex.len() % 2 != 0 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err(format!("invalid hex data: {token}"));
        }
        for index in (0..hex.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&hex[index..index + 2], 16).map_err(|e| e.to_string())?);
        }
    }
    if bytes.is_empty() {
        return Err("no data".into());
    }
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ui::windows) enum MemCopyFormat {
    HexSpaced,
    HexContiguous,
    CArray,
    Decimal,
    Text,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::ui::windows) enum MemRwAction {
    Refresh,
    Copy,
    CopyAs(MemCopyFormat),
    PasteText,
    PasteHex,
    Undo,
    CommitEdits,
    DiscardEdits,
    RestoreSelection,
    Encoding(usize),
    Decimal(bool),
    Signed(bool),
    LoadSymbols,
    ToggleOnlyData,
    ToggleShowOffset,
    UnitWidth(usize),
    LineWidth(usize),
    BigEndian(bool),
    OpenNotepad,
    SelectAll,
}

pub(in crate::ui::windows) fn mem_decode_codepage(bytes: &[u8], codepage: u32) -> String {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;
    if bytes.is_empty() {
        return String::new();
    }
    let length = bytes.len().min(i32::MAX as usize) as i32;
    unsafe {
        let needed =
            MultiByteToWideChar(codepage, 0, bytes.as_ptr(), length, std::ptr::null_mut(), 0);
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            length,
            wide.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            String::from_utf8_lossy(bytes).into_owned()
        } else {
            String::from_utf16_lossy(&wide[..written as usize])
        }
    }
}

pub(in crate::ui::windows) fn mem_encode_codepage(
    text: &str,
    codepage: u32,
) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Globalization::WideCharToMultiByte;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let wide: Vec<u16> = text.encode_utf16().collect();
    let length = wide.len().min(i32::MAX as usize) as i32;
    unsafe {
        let needed = WideCharToMultiByte(
            codepage,
            0,
            wide.as_ptr(),
            length,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if needed <= 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut output = vec![0u8; needed as usize];
        let written = WideCharToMultiByte(
            codepage,
            0,
            wide.as_ptr(),
            length,
            output.as_mut_ptr(),
            needed,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if written <= 0 {
            Err(std::io::Error::last_os_error().to_string())
        } else {
            output.truncate(written as usize);
            Ok(output)
        }
    }
}

pub(in crate::ui::windows) fn mem_decode_utf16(bytes: &[u8], big_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| {
            if big_endian {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_le_bytes([chunk[0], chunk[1]])
            }
        })
        .collect();
    let mut text = String::new();
    for item in char::decode_utf16(units) {
        text.push(item.unwrap_or('\u{FFFD}'));
    }
    if bytes.len() % 2 == 1 {
        text.push('\u{FFFD}');
    }
    text
}

pub(in crate::ui::windows) fn mem_decode_text(bytes: &[u8], encoding: usize) -> String {
    match encoding {
        1 => mem_decode_codepage(bytes, 0),
        2 => mem_decode_codepage(bytes, 936),
        3 => mem_decode_utf16(bytes, false),
        4 => mem_decode_utf16(bytes, true),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

pub(in crate::ui::windows) fn mem_encode_text(
    text: &str,
    encoding: usize,
) -> Result<Vec<u8>, String> {
    match encoding {
        1 => mem_encode_codepage(text, 0),
        2 => mem_encode_codepage(text, 936),
        3 => Ok(text.encode_utf16().flat_map(u16::to_le_bytes).collect()),
        4 => Ok(text.encode_utf16().flat_map(u16::to_be_bytes).collect()),
        _ => Ok(text.as_bytes().to_vec()),
    }
}

pub(in crate::ui::windows) fn mem_encoding_label(index: usize) -> String {
    match index {
        1 => t!("encoding_ansi").to_string(),
        2 => t!("encoding_gbk").to_string(),
        3 => t!("encoding_utf16le").to_string(),
        4 => t!("encoding_utf16be").to_string(),
        _ => t!("encoding_utf8").to_string(),
    }
}

pub(in crate::ui::windows) fn mem_byte_value(s: &MemRwState, index: usize) -> u8 {
    s.edits
        .get(&index)
        .copied()
        .or_else(|| s.bytes.get(index).copied())
        .unwrap_or(0)
}

pub(in crate::ui::windows) fn mem_unit_bounds(s: &MemRwState, byte: usize) -> (usize, usize) {
    let width = s.unit_width.clamp(1, 8);
    let start = (byte / width) * width;
    let len = width.min(s.loaded_size.saturating_sub(start));
    (start, len)
}

pub(in crate::ui::windows) fn mem_display_byte(
    big_endian: bool,
    start: usize,
    len: usize,
    index: usize,
) -> usize {
    if big_endian {
        start + index
    } else {
        start + len - 1 - index
    }
}

pub(in crate::ui::windows) fn mem_display_index(
    big_endian: bool,
    start: usize,
    len: usize,
    byte: usize,
) -> usize {
    if big_endian {
        byte.saturating_sub(start)
    } else {
        start + len - 1 - byte.min(start + len - 1)
    }
}

pub(in crate::ui::windows) fn mem_format_unit(
    bytes: &[u8],
    edits: &HashMap<usize, u8>,
    decimal: bool,
    signed: bool,
    big_endian: bool,
    start: usize,
    len: usize,
) -> (String, bool) {
    let mut value = 0u64;
    let mut edited = false;
    for index in 0..len {
        let byte_index = mem_display_byte(big_endian, start, len, index);
        if edits.contains_key(&byte_index) {
            edited = true;
        }
        let byte = edits
            .get(&byte_index)
            .copied()
            .or_else(|| bytes.get(byte_index).copied())
            .unwrap_or(0);
        value = (value << 8) | byte as u64;
    }
    let text = if decimal {
        if signed {
            let bits = len * 8;
            if bits >= 64 {
                (value as i64).to_string()
            } else if bits > 0 {
                let sign = 1u64 << (bits - 1);
                let signed_value = if value & sign != 0 {
                    value as i64 - (1i64 << bits)
                } else {
                    value as i64
                };
                signed_value.to_string()
            } else {
                "0".into()
            }
        } else {
            value.to_string()
        }
    } else {
        format!("{:0width$X}", value, width = len * 2)
    };
    (text, edited)
}

pub(in crate::ui::windows) fn mem_clicked_digit_at(
    start: usize,
    len: usize,
    big_endian: bool,
    digit_index: usize,
) -> (usize, bool) {
    if len == 0 {
        return (start, false);
    }
    let byte_index = (digit_index / 2).min(len - 1);
    let byte = mem_display_byte(big_endian, start, len, byte_index);
    (byte, digit_index % 2 == 1)
}

pub(in crate::ui::windows) fn mem_unit_column_width(unit_width: usize, decimal: bool) -> f32 {
    if decimal {
        let digits = match unit_width {
            1 => 3,
            2 => 5,
            4 => 10,
            _ => 20,
        };
        digits as f32 * 9.0 + 8.0
    } else {
        unit_width as f32 * 22.0
    }
}
pub(in crate::ui::windows) const HEX_ROW_HEIGHT: u32 = 19;
pub(in crate::ui::windows) const HEX_GROUP_GAP: f32 = 10.0;

#[derive(Clone, Copy)]
pub(in crate::ui::windows) enum HexColumnKind {
    Offset,
    Separator,
    Unit(usize),
    Text,
}

pub(in crate::ui::windows) fn mem_prev_display_digit(
    s: &MemRwState,
    byte: usize,
    low: bool,
) -> Option<(usize, bool)> {
    if low {
        return Some((byte, false));
    }
    let (start, len) = mem_unit_bounds(s, byte);
    if len == 0 {
        return None;
    }
    let index = mem_display_index(s.big_endian, start, len, byte);
    if index > 0 {
        Some((mem_display_byte(s.big_endian, start, len, index - 1), true))
    } else if start > 0 {
        let prev_start = start - s.unit_width.clamp(1, 8);
        let prev_len = s.unit_width.clamp(1, 8).min(s.loaded_size - prev_start);
        if prev_len == 0 {
            return None;
        }
        Some((
            mem_display_byte(s.big_endian, prev_start, prev_len, prev_len - 1),
            true,
        ))
    } else {
        None
    }
}

pub(in crate::ui::windows) fn mem_next_display_digit(
    s: &MemRwState,
    byte: usize,
    low: bool,
) -> Option<(usize, bool)> {
    if !low {
        return Some((byte, true));
    }
    let (start, len) = mem_unit_bounds(s, byte);
    if len == 0 {
        return None;
    }
    let index = mem_display_index(s.big_endian, start, len, byte);
    if index + 1 < len {
        Some((mem_display_byte(s.big_endian, start, len, index + 1), false))
    } else {
        let width = s.unit_width.clamp(1, 8);
        let next_start = start + len;
        if len == width && next_start < s.loaded_size {
            let next_len = width.min(s.loaded_size - next_start);
            Some((
                mem_display_byte(s.big_endian, next_start, next_len, 0),
                false,
            ))
        } else {
            None
        }
    }
}

pub(in crate::ui::windows) fn mem_visual_selection(
    s: &MemRwState,
    anchor: usize,
    target: usize,
) -> ByteSelection {
    if s.loaded_size == 0 {
        return ByteSelection::new();
    }
    let line_width = s.line_width.clamp(1, 64);
    let unit_width = s.unit_width.clamp(1, 8);
    let units_per_row = line_width.div_ceil(unit_width).max(1);
    let anchor = anchor.min(s.loaded_size - 1);
    let target = target.min(s.loaded_size - 1);
    if s.big_endian || unit_width == 1 {
        let (start, end) = if anchor <= target {
            (anchor, target)
        } else {
            (target, anchor)
        };
        return ByteSelection::from_range(start, end + 1);
    }
    let visual_key = |byte: usize| -> usize {
        let row = byte / line_width;
        let row_start = row * line_width;
        let unit = (byte - row_start) / unit_width;
        let unit_start = row_start + unit * unit_width;
        let unit_len = unit_width.min(s.loaded_size - unit_start);
        row_start + unit * unit_width + mem_display_index(s.big_endian, unit_start, unit_len, byte)
    };
    let anchor_key = visual_key(anchor);
    let target_key = visual_key(target);
    let (lo, hi) = if anchor_key <= target_key {
        (anchor_key, target_key)
    } else {
        (target_key, anchor_key)
    };
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for row in lo / line_width..=hi / line_width {
        let row_start = row * line_width;
        for unit in 0..units_per_row {
            let unit_start = row_start + unit * unit_width;
            if unit_start >= s.loaded_size {
                break;
            }
            let unit_len = unit_width.min(s.loaded_size - unit_start);
            let visual_base = row_start + unit * unit_width;
            let visual_end = visual_base + unit_len - 1;
            if hi < visual_base || lo > visual_end {
                continue;
            }
            let display_lo = lo.saturating_sub(visual_base);
            let display_hi = hi.saturating_sub(visual_base).min(unit_len - 1);
            let (start, end) = if s.big_endian {
                (unit_start + display_lo, unit_start + display_hi)
            } else {
                (
                    unit_start + unit_len - 1 - display_hi,
                    unit_start + unit_len - 1 - display_lo,
                )
            };
            if let Some(last) = ranges.last_mut()
                && start <= last.1.saturating_add(1)
            {
                last.1 = last.1.max(end);
            } else {
                ranges.push((start, end));
            }
        }
    }
    ByteSelection::from_ranges(ranges)
}

pub(in crate::ui::windows) fn mem_hex_selection_indices(s: &MemRwState) -> Vec<usize> {
    let mut indices: Vec<usize> = s
        .hex_selection
        .iter()
        .filter(|index| *index < s.loaded_size)
        .collect();
    if indices.is_empty()
        && let Some(cursor) = s.hex_cursor.filter(|cursor| *cursor < s.loaded_size)
    {
        indices.push(cursor);
    }
    indices
}

pub(in crate::ui::windows) fn mem_format_display_text(data: &[u8]) -> String {
    data.iter()
        .map(|byte| {
            if (0x20..0x7F).contains(byte) {
                *byte as char
            } else {
                '.'
            }
        })
        .collect()
}

pub(in crate::ui::windows) fn mem_format_selection_text(
    s: &MemRwState,
    indices: &[usize],
    format: MemCopyFormat,
) -> String {
    let data: Vec<u8> = indices
        .iter()
        .map(|index| mem_byte_value(s, *index))
        .collect();
    match format {
        MemCopyFormat::HexSpaced => data
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<_>>()
            .join(" "),
        MemCopyFormat::HexContiguous => data
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<String>(),
        MemCopyFormat::CArray => {
            let width = s.line_width.max(1);
            data.chunks(width)
                .map(|chunk| {
                    chunk
                        .iter()
                        .map(|byte| format!("0x{byte:02X}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .collect::<Vec<_>>()
                .join(",\n")
        }
        MemCopyFormat::Decimal => data
            .iter()
            .map(|byte| byte.to_string())
            .collect::<Vec<_>>()
            .join(" "),
        MemCopyFormat::Text => mem_format_display_text(&data),
    }
}

pub(in crate::ui::windows) fn mem_paste_bytes(
    s: &mut MemRwState,
    data: &[u8],
) -> Result<usize, String> {
    if data.is_empty() {
        return Err(t!("memrw_paste_empty").to_string());
    }
    if !s.has_data || s.loaded_size == 0 {
        return Err(t!("memrw_no_data").to_string());
    }
    let start = s
        .hex_selection
        .iter()
        .next()
        .or(s.hex_cursor)
        .unwrap_or(0)
        .min(s.loaded_size.saturating_sub(1));
    // 粘贴按当前缓冲区长度截断，不把放在尾部的选区视为错误。
    let data = &data[..data.len().min(s.loaded_size - start)];
    let mut undo_changes: Vec<(usize, Option<u8>)> = Vec::new();
    for (offset, byte) in data.iter().enumerate() {
        let index = start + offset;
        let original = s.bytes.get(index).copied().unwrap_or(0);
        let previous = s.edits.get(&index).copied();
        if *byte == original {
            s.edits.remove(&index);
        } else {
            s.edits.insert(index, *byte);
        }
        if s.edits.get(&index).copied() != previous {
            undo_changes.push((index, previous));
        }
    }
    if !undo_changes.is_empty() {
        s.undo_stack.push(undo_changes);
    }
    s.hex_selection.clear();
    s.hex_anchor = None;
    let last = start + data.len() - 1;
    s.hex_cursor = Some(last);
    s.hex_low_nibble = true;
    Ok(data.len())
}

pub(in crate::ui::windows) fn mem_normalize_paste_hex(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if ch.is_whitespace() || matches!(ch, ',' | '{' | '}' | '[' | ']' | ';') {
                ' '
            } else {
                ch
            }
        })
        .collect::<String>()
}

pub(in crate::ui::windows) fn mem_render_hex_view_text(s: &MemRwState) -> String {
    let line_width = s.line_width.clamp(1, 64);
    let unit_width = s.unit_width.clamp(1, 8);
    let mut out = String::new();
    let mut row_start = 0usize;
    while row_start < s.loaded_size {
        let row_end = (row_start + line_width).min(s.loaded_size);
        if s.show_offset && !s.only_data {
            out.push_str(&format!(
                "0x{:016X}  ",
                s.loaded_addr.wrapping_add(row_start as u64)
            ));
        }
        let mut unit_start = row_start;
        while unit_start < row_end {
            let unit_len = unit_width.min(row_end - unit_start);
            let (text, _) = mem_format_unit(
                &s.bytes,
                &s.edits,
                s.decimal,
                s.signed,
                s.big_endian,
                unit_start,
                unit_len,
            );
            out.push_str(&text);
            out.push(' ');
            unit_start += unit_len;
        }
        if !s.only_data {
            out.push(' ');
            for index in row_start..row_end {
                let byte = s
                    .edits
                    .get(&index)
                    .copied()
                    .or_else(|| s.bytes.get(index).copied())
                    .unwrap_or(0);
                out.push(if (0x20..0x7F).contains(&byte) {
                    byte as char
                } else {
                    '.'
                });
            }
        }
        out.push_str("\r\n");
        row_start += line_width;
    }
    out
}

pub(in crate::ui::windows) fn mem_render_disasm_view_text(s: &MemRwState) -> String {
    let mut out = String::new();
    for line in mem_disasm_lines(s) {
        if s.only_data {
            out.push_str(&line.text);
        } else {
            out.push_str(&format!("{}\t{}\t{}", line.addr_text, line.hex, line.text));
        }
        if let Some(symbol) = s.symbols.get(&line.address) {
            out.push_str(&format!(" ; {symbol}"));
        }
        out.push_str("\r\n");
    }
    out
}

pub(in crate::ui::windows) fn mem_notepad_content(s: &MemRwState) -> Result<String, String> {
    match s.view {
        0 => {
            if !s.has_data || s.bytes.is_empty() {
                return Err(t!("memrw_no_data").to_string());
            }
            Ok(mem_render_hex_view_text(s))
        }
        1 => {
            if !s.has_data || s.bytes.is_empty() {
                return Err(t!("memrw_no_data").to_string());
            }
            Ok(mem_render_disasm_view_text(s))
        }
        2 => {
            if !s.has_data || s.bytes.is_empty() {
                return Err(t!("memrw_no_data").to_string());
            }
            Ok(mem_decode_text(&s.bytes, s.mem_encoding))
        }
        _ => Ok(s.output.clone()),
    }
}
