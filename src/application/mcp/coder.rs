//! 编码转换、表达式求值、常量查询、AccessMask、算法与汇编类 MCP 工具。

use serde_json::{Value, json};

use crate::application::mcp::error::ToolError;
use crate::application::mcp::util::rows_page;
use crate::domain::coder;

fn shared_rows(key: &'static str) -> &'static [Vec<String>] {
    let extras = crate::data::embedded_extras();
    match key {
        "CK_NTSTATUS" => extras.ck_ntstatus.as_slice(),
        "CK_MSGID" => extras.ck_msgid.as_slice(),
        _ => &[],
    }
}

fn parse_int(text: &str) -> Result<i128, ToolError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid("input is empty"));
    }
    crate::domain::common::parse_i128_auto(trimmed)
        .ok_or_else(|| ToolError::invalid(format!("cannot parse number: {text}")))
}

pub fn codepoints_convert(
    text: &str,
    format: Option<&str>,
    width: Option<u32>,
    radix: Option<&str>,
) -> Result<Value, ToolError> {
    let fmt = match format
        .unwrap_or("none")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "none" | "" => 0usize,
        "\\x" | "x" => 1,
        "0x" => 2,
        "\\u" | "u" => 3,
        "," | "comma" => 4,
        "space" => 5,
        "asm" => 6,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown format: {other}; expected none/\\x/0x/\\u/comma/space/asm"
            )));
        }
    };
    let width = width.unwrap_or(1).clamp(1, 4) as usize;
    let radix = match radix.unwrap_or("hex").trim().to_ascii_lowercase().as_str() {
        "hex" => 0usize,
        "decimal" | "dec" => 1,
        "octal" | "oct" => 2,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown radix: {other}; expected hex/decimal/octal"
            )));
        }
    };
    let utf8 = text.as_bytes().to_vec();
    let ascii: Vec<u8> = text
        .chars()
        .map(|ch| {
            let cp = ch as u32;
            if cp < 128 { cp as u8 } else { b'?' }
        })
        .collect();
    let utf16le = coder::utf16_bytes(text, true);
    let utf16be = coder::utf16_bytes(text, false);
    let utf32le = coder::utf32_bytes(text, true);
    let utf32be = coder::utf32_bytes(text, false);
    let utf7 = coder::utf7_bytes(text);
    let rows: Vec<Value> = [
        ("default_encoding", &utf8),
        ("ASCII", &ascii),
        ("UTF-7", &utf7),
        ("UTF-8", &utf8),
        ("UTF-16LE", &utf16le),
        ("UTF-16BE", &utf16be),
        ("UTF-32LE", &utf32le),
        ("UTF-32BE", &utf32be),
    ]
    .into_iter()
    .map(|(label, bytes)| {
        json!({
            "encoding": label,
            "formatted": coder::format_bytes(bytes, fmt, width, radix),
            "hex": hex::encode_upper(bytes),
        })
    })
    .collect();
    Ok(json!({
        "text": text,
        "width": width,
        "format": fmt,
        "radix": radix,
        "rows": rows,
    }))
}

fn parse_math_size(size: Option<&str>) -> Result<usize, ToolError> {
    match size.unwrap_or("dword").trim().to_ascii_lowercase().as_str() {
        "0" | "byte" | "8" => Ok(0),
        "1" | "word" | "16" => Ok(1),
        "2" | "dword" | "32" => Ok(2),
        "3" | "qword" | "64" => Ok(3),
        "4" | "bignumber" | "big" | "128" => Ok(4),
        other => Err(ToolError::invalid(format!(
            "unknown size: {other}; expected BYTE/WORD/DWORD/QWORD/BigNumber"
        ))),
    }
}

pub fn math_eval(
    expr: &str,
    size: Option<&str>,
    signed: Option<bool>,
    endian: Option<&str>,
    pretty: Option<bool>,
    pad0: Option<bool>,
) -> Result<Value, ToolError> {
    if expr.trim().is_empty() {
        return Err(ToolError::invalid("expression is empty"));
    }
    let size = parse_math_size(size)?;
    let endian_be = match endian
        .unwrap_or("little")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "little" | "le" => false,
        "big" | "be" => true,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown endian: {other}; expected little/big"
            )));
        }
    };
    let rows = coder::compute_math(
        expr,
        size,
        signed.unwrap_or(false),
        endian_be,
        pretty.unwrap_or(false),
        pad0.unwrap_or(false),
    )
    .ok_or_else(|| ToolError::invalid("expression is empty"))?;
    let mut result = serde_json::Map::new();
    for (key, value) in rows {
        result.insert(key, Value::String(value));
    }
    Ok(json!({
        "expression": expr,
        "result": result,
    }))
}

fn error_message(code: u32) -> &'static str {
    match code & 0xFFFF {
        0 => "Success",
        2 => "File not found",
        3 => "Path not found",
        5 => "Access denied",
        0x57 => "Invalid parameter",
        _ => "",
    }
}

pub fn constants_convert(input: &str) -> Result<Value, ToolError> {
    let value = parse_int(input)?;
    let raw = value as u64 as u32;
    let (dos, nt, hr) = if raw >= 0xC000_0000 {
        let low = raw & 0xFFFF;
        (low, raw, 0x8007_0000u32 | low)
    } else if raw >= 0x8000_0000 {
        let low = raw & 0xFFFF;
        (low, low, raw)
    } else {
        (raw, raw, 0x8007_0000u32 | (raw & 0xFFFF))
    };
    let known = if nt >= 0xC000_0000 { nt } else { dos };
    Ok(json!({
        "input": input,
        "dos_error": dos,
        "ntstatus": format!("0x{nt:08X}"),
        "hresult": format!("0x{hr:08X}"),
        "message": error_message(known),
    }))
}

fn lookup_table(
    key: &'static str,
    query: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let rows = shared_rows(key);
    let query = query.unwrap_or("").trim().to_ascii_lowercase();
    let filtered: Vec<&Vec<String>> = if query.is_empty() {
        rows.iter().collect()
    } else {
        rows.iter()
            .filter(|row| {
                row.iter()
                    .any(|cell| cell.to_ascii_lowercase().contains(&query))
            })
            .collect()
    };
    let total = filtered.len();
    let (offset, limit) = crate::application::mcp::util::page_bounds(offset, limit);
    let page: Vec<&Vec<String>> = filtered.into_iter().skip(offset).take(limit).collect();
    Ok(serde_json::json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": page,
    }))
}

pub fn ntstatus_lookup(
    query: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    lookup_table("CK_NTSTATUS", query, offset, limit)
}

pub fn winmsg_lookup(
    query: Option<&str>,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    lookup_table("CK_MSGID", query, offset, limit)
}

pub fn access_mask(
    kind: &str,
    mask: &str,
    offset: Option<u64>,
    limit: Option<u64>,
) -> Result<Value, ToolError> {
    let key = coder::ACCESS_TYPES
        .iter()
        .find(|(type_key, label)| {
            type_key.eq_ignore_ascii_case(kind.trim()) || label.eq_ignore_ascii_case(kind.trim())
        })
        .map(|(type_key, _)| *type_key)
        .ok_or_else(|| {
            ToolError::invalid(format!(
                "unknown access mask type: {kind}; expected one of {}",
                coder::ACCESS_TYPES
                    .iter()
                    .map(|(type_key, _)| *type_key)
                    .collect::<Vec<_>>()
                    .join("/")
            ))
        })?;
    let flags = crate::data::embedded_extras()
        .ck_access_flags
        .get(key)
        .ok_or_else(|| ToolError::not_found(format!("no access flags table for type: {key}")))?;
    let text = coder::access_mask_update(mask, flags);
    if text == "invalid access mask" {
        return Err(ToolError::invalid(format!("invalid access mask: {mask}")));
    }
    let mut value = rows_page(
        &text
            .lines()
            .map(|line| vec![line.to_owned()])
            .collect::<Vec<_>>(),
        offset,
        limit,
    );
    value["type"] = json!(key);
    value["mask"] = json!(mask);
    Ok(value)
}

pub fn algorithms(
    algorithm: &str,
    input_mode: Option<&str>,
    data: &str,
    key: Option<&str>,
) -> Result<Value, ToolError> {
    let normalized = algorithm.trim().to_ascii_lowercase().replace('_', "-");
    let (index, label) = coder::ALG_TYPES
        .iter()
        .enumerate()
        .find(|(_, (name, key))| name.eq_ignore_ascii_case(algorithm.trim()) || *key == normalized)
        .map(|(index, (name, _))| (index, *name))
        .ok_or_else(|| {
            ToolError::invalid(format!(
                "unknown algorithm: {algorithm}; expected one of {}",
                coder::ALG_TYPES
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
    let mode = match input_mode
        .unwrap_or("text")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "text" | "utf8" => 0usize,
        "hex" | "bytes" => 1,
        other => {
            return Err(ToolError::invalid(format!(
                "unknown input mode: {other}; expected text/hex"
            )));
        }
    };
    let key = key.unwrap_or("");
    if index >= 14 && key.is_empty() {
        return Err(ToolError::invalid(
            "key is required for cipher/XOR algorithms",
        ));
    }
    if data.len() > 4 * 1024 * 1024 {
        return Err(ToolError::invalid("input exceeds 4 MiB"));
    }
    let output = coder::alg_update(index, mode, data, key);
    if output == "key cannot be empty" {
        return Err(ToolError::invalid(
            "key is required for cipher/XOR algorithms",
        ));
    }
    Ok(json!({
        "algorithm": label,
        "input_mode": if mode == 0 { "text" } else { "hex" },
        "result": output,
    }))
}

fn parse_asm_arch(arch: Option<&str>) -> Result<usize, ToolError> {
    match arch.unwrap_or("x64").trim().to_ascii_lowercase().as_str() {
        "x64" | "amd64" | "64" => Ok(0),
        "x86" | "32" => Ok(1),
        "x86_16" | "16" => Ok(2),
        other => Err(ToolError::invalid(format!(
            "unknown architecture: {other}; expected x64/x86/x86_16"
        ))),
    }
}

fn parse_asm_format(format: Option<&str>) -> Result<usize, ToolError> {
    match format.unwrap_or("hex").trim().to_ascii_lowercase().as_str() {
        "raw" | "hex" | "bytes" => Ok(0),
        "spaced" | "space" => Ok(1),
        "\\x" | "rust" => Ok(2),
        "c" | "carray" => Ok(3),
        other => Err(ToolError::invalid(format!(
            "unknown output format: {other}; expected raw/spaced/\\x/c"
        ))),
    }
}

pub fn asm_assemble(
    code: &str,
    arch: Option<&str>,
    format: Option<&str>,
) -> Result<Value, ToolError> {
    let arch_index = parse_asm_arch(arch)?;
    let format_index = parse_asm_format(format)?;
    let output = coder::assemble(code, format_index, arch_index)
        .map_err(|error| ToolError::invalid(error))?;
    Ok(json!({ "output": output }))
}

pub fn asm_disassemble(input: &str, arch: Option<&str>) -> Result<Value, ToolError> {
    let arch_index = parse_asm_arch(arch)?;
    let bytes = crate::application::mcp::util::decode_hex(input)?;
    let hex = hex::encode(bytes);
    let text = coder::disassemble(&hex, arch_index).map_err(|error| ToolError::invalid(error))?;
    Ok(json!({ "assembly": text }))
}
