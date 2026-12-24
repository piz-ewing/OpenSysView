//! UTF-16 / REG_MULTI_SZ 编解码辅助，集中各处重复的字节转换。

/// 解码 UTF-16LE 字节，按首个 NUL 截止（允许缺少 NUL）。
pub(crate) fn decode_utf16le_until_nul(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

/// 将 REG_MULTI_SZ 单元序列解码为字符串列表；忽略末尾终止空串。
pub(crate) fn multisz_from_units(units: &[u16]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut start = 0usize;
    for index in 0..units.len() {
        if units[index] == 0 {
            strings.push(String::from_utf16_lossy(&units[start..index]));
            start = index + 1;
        }
    }
    if strings.last().is_some_and(String::is_empty) {
        strings.pop();
    }
    strings
}

/// 将 REG_MULTI_SZ 字节流解码为字符串列表。
pub(crate) fn multisz_from_bytes(bytes: &[u8]) -> Vec<String> {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    multisz_from_units(&units)
}

/// 编码为 REG_MULTI_SZ 的 UTF-16 单元序列（每个字符串 NUL 结尾，最后再补 NUL）。
pub(crate) fn multisz_units(strings: &[String]) -> Vec<u16> {
    let mut units = Vec::new();
    for value in strings {
        units.extend(value.encode_utf16());
        units.push(0);
    }
    units.push(0);
    units
}

/// 编码为 REG_MULTI_SZ 字节序列。
pub(crate) fn multisz_bytes(strings: &[String]) -> Vec<u8> {
    multisz_units(strings)
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// 编码单个 REG_SZ 为以 NUL 结尾的 UTF-16LE 字节。
pub(crate) fn utf16z_bytes(text: &str) -> Vec<u8> {
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    units.into_iter().flat_map(u16::to_le_bytes).collect()
}
