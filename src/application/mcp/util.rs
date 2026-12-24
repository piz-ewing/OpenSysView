//! MCP 工具共用的参数解析、分页与表格序列化。

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::domain::process_details::DetailTable;
use crate::domain::scanner::ScanTable;

pub const DEFAULT_LIMIT: usize = 200;
pub const MAX_LIMIT: usize = 2000;

pub fn parse_address(text: &str, field: &str) -> Result<u64, ToolError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid(format!("{field} is empty")));
    }
    crate::domain::common::parse_u64_auto(trimmed)
        .ok_or_else(|| ToolError::invalid(format!("{field} is not a valid address: {text}")))
}

pub fn parse_u32(text: &str, field: &str) -> Result<u32, ToolError> {
    let value = parse_address(text, field)?;
    u32::try_from(value).map_err(|_| ToolError::invalid(format!("{field} out of range: {text}")))
}

pub fn validate_pid(pid: u32) -> Result<(), ToolError> {
    if pid == 0 {
        return Err(ToolError::invalid("pid must be positive"));
    }
    Ok(())
}

pub fn validate_path(path: &str, field: &str) -> Result<String, ToolError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid(format!("{field} is empty")));
    }
    if trimmed.contains('\0') {
        return Err(ToolError::invalid(format!("{field} contains NUL")));
    }
    Ok(trimmed.to_owned())
}

pub fn validate_name(name: &str, field: &str) -> Result<String, ToolError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid(format!("{field} is empty")));
    }
    Ok(trimmed.to_owned())
}

pub fn page_bounds(offset: Option<u64>, limit: Option<u64>) -> (usize, usize) {
    let offset = offset.unwrap_or(0).min(usize::MAX as u64) as usize;
    let limit = limit
        .unwrap_or(DEFAULT_LIMIT as u64)
        .clamp(1, MAX_LIMIT as u64) as usize;
    (offset, limit)
}

pub fn rows_page(rows: &[Vec<String>], offset: Option<u64>, limit: Option<u64>) -> Value {
    let total = rows.len();
    let (offset, limit) = page_bounds(offset, limit);
    let page: Vec<&Vec<String>> = rows.iter().skip(offset).take(limit).collect();
    json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": page,
    })
}

pub fn columns_of(table: &DetailTable) -> Vec<String> {
    table.columns.iter().map(|(name, _)| name.clone()).collect()
}

pub fn detail_table_page(table: &DetailTable, offset: Option<u64>, limit: Option<u64>) -> Value {
    let total = table.rows.len();
    let (offset, limit) = page_bounds(offset, limit);
    let rows: Vec<&Vec<String>> = table.rows.iter().skip(offset).take(limit).collect();
    json!({
        "columns": columns_of(table),
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": rows,
    })
}

pub fn scan_table_page(table: &ScanTable, offset: Option<u64>, limit: Option<u64>) -> Value {
    let total = table.rows.len();
    let (offset, limit) = page_bounds(offset, limit);
    let rows: Vec<&Vec<String>> = table.rows.iter().skip(offset).take(limit).collect();
    json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "truncated": table.truncated,
        "rows": rows,
    })
}

pub fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn encode_base64(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByteEncoding {
    Base64,
    Hex,
    Both,
}

pub fn parse_byte_encoding(encoding: Option<&str>) -> Result<ByteEncoding, ToolError> {
    match encoding.map(str::trim).filter(|text| !text.is_empty()) {
        None | Some("base64") => Ok(ByteEncoding::Base64),
        Some("hex") => Ok(ByteEncoding::Hex),
        Some("both") => Ok(ByteEncoding::Both),
        Some(other) => Err(ToolError::invalid(format!(
            "unknown encoding: {other}; expected base64, hex, or both"
        ))),
    }
}

pub fn encoded_byte_fields(bytes: &[u8], encoding: ByteEncoding) -> Vec<(&'static str, String)> {
    let mut fields = Vec::new();
    if matches!(encoding, ByteEncoding::Base64 | ByteEncoding::Both) {
        fields.push(("base64", encode_base64(bytes)));
    }
    if matches!(encoding, ByteEncoding::Hex | ByteEncoding::Both) {
        fields.push(("hex", encode_hex(bytes)));
    }
    fields
}

pub fn decode_base64_limited(text: &str, max_bytes: usize) -> Result<Vec<u8>, ToolError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid("base64 payload is empty"));
    }
    let cleaned_len = trimmed
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .count();
    let padding = trimmed
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'=')
        .count()
        .min(2);
    let estimate = cleaned_len
        .saturating_div(4)
        .saturating_mul(3)
        .saturating_sub(padding);
    if estimate > max_bytes {
        return Err(ToolError::invalid(format!(
            "payload exceeds {max_bytes} bytes"
        )));
    }
    let decoded = BASE64_STANDARD
        .decode(trimmed)
        .map_err(|error| ToolError::invalid(format!("invalid base64: {error}")))?;
    if decoded.len() > max_bytes {
        return Err(ToolError::invalid(format!(
            "payload exceeds {max_bytes} bytes"
        )));
    }
    Ok(decoded)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

pub fn decode_hex_limited(text: &str, max_bytes: usize) -> Result<Vec<u8>, ToolError> {
    let digit_count = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .count();
    if digit_count % 2 != 0 {
        return Err(ToolError::invalid("invalid hex: odd number of digits"));
    }
    if digit_count / 2 > max_bytes {
        return Err(ToolError::invalid(format!(
            "payload exceeds {max_bytes} bytes"
        )));
    }
    let mut output = Vec::with_capacity(digit_count / 2);
    let mut high: Option<u8> = None;
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        let Some(nibble) = hex_nibble(byte) else {
            return Err(ToolError::invalid(format!(
                "invalid hex: unexpected character 0x{byte:02X}"
            )));
        };
        if let Some(high) = high.take() {
            output.push((high << 4) | nibble);
        } else {
            high = Some(nibble);
        }
    }
    if high.is_some() {
        return Err(ToolError::invalid("invalid hex: odd number of digits"));
    }
    Ok(output)
}

pub fn decode_hex(text: &str) -> Result<Vec<u8>, ToolError> {
    decode_hex_limited(text, usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_limit_clamps_before_narrowing() {
        assert_eq!(page_bounds(None, Some(u64::MAX)).1, MAX_LIMIT);
        assert_eq!(page_bounds(None, Some((1u64 << 32) + 10)).1, MAX_LIMIT);
        assert_eq!(page_bounds(None, Some(0)).1, 1);
        assert_eq!(page_bounds(None, None).1, DEFAULT_LIMIT);
    }
}
