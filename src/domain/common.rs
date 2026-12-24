/// 与 UI 框架无关的通用领域工具。
use simplematch::{Options, dowild_with};
use std::cmp::Ordering;

/// 列表/进程筛选使用的模式匹配器。
///
/// 启用 `wildcard` 时使用 `simplematch` 通配符匹配（`*` 匹配任意序列，
/// `?` 匹配任意单字符，忽略 ASCII 大小写），并自动按“包含”匹配，保持
/// 普通筛选输入无需额外加 `*` 的直觉行为；关闭时仍为不区分大小写的字面包含。
pub struct WildcardMatcher {
    empty: bool,
    query_lower: String,
    pattern: Option<String>,
}

impl WildcardMatcher {
    pub fn new(query: &str, wildcard: bool) -> Self {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Self {
                empty: true,
                query_lower: String::new(),
                pattern: None,
            };
        }
        if wildcard {
            Self {
                empty: false,
                query_lower: String::new(),
                pattern: Some(format!("*{trimmed}*")),
            }
        } else {
            Self {
                empty: false,
                query_lower: trimmed.to_lowercase(),
                pattern: None,
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.empty
    }

    pub fn is_match(&self, text: &str) -> bool {
        if self.empty {
            return true;
        }
        if let Some(pattern) = &self.pattern {
            return dowild_with(
                pattern.as_bytes(),
                text.as_bytes(),
                Options::default().case_insensitive(true),
            );
        }
        contains_case_insensitive(text, &self.query_lower)
    }

    pub fn matches_any(&self, texts: &[&str]) -> bool {
        if self.empty {
            return true;
        }
        texts.iter().any(|text| self.is_match(text))
    }

    pub fn matches_cells(&self, cells: &[String], filter_type: usize) -> bool {
        if self.empty {
            return true;
        }
        if filter_type == 0 {
            cells.iter().any(|cell| self.is_match(cell))
        } else {
            cells
                .get(filter_type.saturating_sub(1))
                .is_some_and(|cell| self.is_match(cell))
        }
    }
}

fn contains_case_insensitive(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let hay = haystack.as_bytes();
        let needle = needle_lower.as_bytes();
        if needle.len() > hay.len() {
            return false;
        }
        return hay.windows(needle.len()).any(|window| {
            window
                .iter()
                .zip(needle)
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
        });
    }
    // Fast path: text without case mappings (e.g. CJK) needs no lowercase allocation.
    if haystack
        .chars()
        .all(|ch| ch.to_lowercase().eq(std::iter::once(ch)))
    {
        return haystack.contains(needle_lower);
    }
    haystack.to_lowercase().contains(needle_lower)
}

pub fn parse_hex_color_u32(text: &str) -> Option<u32> {
    let hex = text.trim().trim_start_matches('#');
    if hex.len() != 6 {
        return None;
    }
    u32::from_str_radix(hex, 16)
        .ok()
        .filter(|value| *value <= 0xFFFFFF)
}

/// 字节数组转大写十六进制字符串（统一通过 `hex` crate 编码）。
pub fn encode_hex_upper(bytes: &[u8]) -> String {
    hex::encode_upper(bytes)
}

/// 字节数组转小写十六进制字符串（统一通过 `hex` crate 编码）。
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// 字节数组转以空格分隔的大写十六进制字符串。
pub fn encode_hex_upper_spaced(bytes: &[u8]) -> String {
    let encoded = hex::encode_upper(bytes);
    let mut out = String::with_capacity(encoded.len() + bytes.len().saturating_sub(1));
    for (index, pair) in encoded.as_bytes().chunks_exact(2).enumerate() {
        if index > 0 {
            out.push(' ');
        }
        out.push_str(std::str::from_utf8(pair).unwrap_or_default());
    }
    out
}

/// 强制 `0x`/`0X` 前缀的十六进制解析（允许 `_` 分隔）。
pub fn parse_u64_prefixed_hex(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))?;
    let cleaned = hex.replace('_', "");
    if cleaned.is_empty() {
        return None;
    }
    u64::from_str_radix(&cleaned, 16).ok()
}

/// 十六进制解析：可有可无 `0x` 前缀，允许 `_` 分隔。
pub fn parse_u64_hex(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let cleaned = hex.replace('_', "");
    if cleaned.is_empty() {
        return None;
    }
    u64::from_str_radix(&cleaned, 16).ok()
}

/// 自动解析 `0x` 十六进制或十进制（允许 `_` 分隔）。
pub fn parse_u64_auto(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with("0x") || trimmed.starts_with("0X") {
        return parse_u64_prefixed_hex(trimmed);
    }
    trimmed.replace('_', "").parse::<u64>().ok()
}

/// 支持 `0x`/`h` 十六进制后缀或十进制的有符号整数解析。
pub fn parse_i128_auto(text: &str) -> Option<i128> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        return i128::from_str_radix(&hex.replace('_', ""), 16).ok();
    }
    if let Some(hex) = lower.strip_suffix('h') {
        return i128::from_str_radix(&hex.replace('_', ""), 16).ok();
    }
    lower.replace('_', "").parse::<i128>().ok()
}

/// 兼容旧入口：`0x` 十六进制或十进制。
pub fn parse_hex_u64(text: &str) -> Option<u64> {
    parse_u64_auto(text)
}

fn parse_hex(s: &str) -> Option<u128> {
    let t = s.trim();
    if t.len() > 2
        && (t.starts_with("0x") || t.starts_with("0X"))
        && t[2..].chars().all(|c| c.is_ascii_hexdigit())
    {
        u128::from_str_radix(&t[2..], 16).ok()
    } else {
        None
    }
}

fn natural_cmp(a: &str, b: &str) -> Ordering {
    let mut a = a;
    let mut b = b;
    loop {
        let (ca, cb) = match (a.chars().next(), b.chars().next()) {
            (Some(ca), Some(cb)) => (ca, cb),
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        };
        if ca.is_ascii_digit() && cb.is_ascii_digit() {
            let a_end = a
                .bytes()
                .position(|byte| !byte.is_ascii_digit())
                .unwrap_or(a.len());
            let b_end = b
                .bytes()
                .position(|byte| !byte.is_ascii_digit())
                .unwrap_or(b.len());
            let ta = a[..a_end].trim_start_matches('0');
            let tb = b[..b_end].trim_start_matches('0');
            let ord = ta.len().cmp(&tb.len()).then_with(|| ta.cmp(tb));
            if ord != Ordering::Equal {
                return ord;
            }
            a = &a[a_end..];
            b = &b[b_end..];
            continue;
        }
        let la = ca.to_lowercase().next().unwrap_or(ca);
        let lb = cb.to_lowercase().next().unwrap_or(cb);
        if la != lb {
            return la.cmp(&lb);
        }
        a = &a[ca.len_utf8()..];
        b = &b[cb.len_utf8()..];
    }
}

/// 解析带单位的字节数/速率（如 `8.54 MB`、`512 B/s`），返回统一到字节的值。
fn parse_size(text: &str) -> Option<f64> {
    let (number, unit) = text.trim().split_once(char::is_whitespace)?;
    let unit = unit.trim();
    let unit = unit.strip_suffix("/s").unwrap_or(unit);
    let factor = match unit {
        "B" => 1.0,
        "KB" => 1024.0,
        "MB" => 1024.0 * 1024.0,
        "GB" => 1024.0 * 1024.0 * 1024.0,
        "TB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let value: f64 = number.parse().ok()?;
    value.is_finite().then_some(value * factor)
}

/// 按合适的单位格式化字节数：`B` / `KB` / `MB` / `GB` / `TB`。
pub fn format_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    if bytes >= KIB * KIB * KIB * KIB {
        format!("{:.2} TB", bytes as f64 / (KIB * KIB * KIB * KIB) as f64)
    } else if bytes >= KIB * KIB * KIB {
        format!("{:.2} GB", bytes as f64 / (KIB * KIB * KIB) as f64)
    } else if bytes >= KIB * KIB {
        format!("{:.2} MB", bytes as f64 / (KIB * KIB) as f64)
    } else if bytes >= KIB {
        format!("{:.2} KB", bytes as f64 / KIB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// Comparator matching the old OpenSysView ordering: empty strings sort last,
/// hex numbers, plain numbers and formatted byte sizes/rates compare by value,
/// everything else compares case-insensitively with natural numeric ordering.
pub fn sort_compare(a: &str, b: &str, dir: i8) -> Ordering {
    let sa = a.trim();
    let sb = b.trim();
    if sa.is_empty() && sb.is_empty() {
        return Ordering::Equal;
    }
    if sa.is_empty() {
        return Ordering::Greater;
    }
    if sb.is_empty() {
        return Ordering::Less;
    }
    if let (Some(x), Some(y)) = (parse_hex(sa), parse_hex(sb)) {
        let o = x.cmp(&y);
        return if dir < 0 { o.reverse() } else { o };
    }
    if let (Ok(x), Ok(y)) = (sa.parse::<f64>(), sb.parse::<f64>()) {
        let o = x.partial_cmp(&y).unwrap_or(Ordering::Equal);
        return if dir < 0 { o.reverse() } else { o };
    }
    if let (Some(x), Some(y)) = (parse_size(sa), parse_size(sb)) {
        let o = x.partial_cmp(&y).unwrap_or(Ordering::Equal);
        return if dir < 0 { o.reverse() } else { o };
    }
    let o = natural_cmp(sa, sb);
    if dir < 0 { o.reverse() } else { o }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matcher_handles_globs_and_plain_substrings() {
        let matcher = WildcardMatcher::new("svc*", true);
        assert!(matcher.is_match("svchost.exe"));
        assert!(WildcardMatcher::new("a?me", true).is_match("Acme Corp"));
        assert!(WildcardMatcher::new("*host*", true).is_match(r"C:\svchost.exe"));
        assert!(!WildcardMatcher::new("svc*", true).is_match("explorer.exe"));
        assert!(WildcardMatcher::new("acme", false).is_match("Acme Corp"));
        assert!(!WildcardMatcher::new("a?me", false).is_match("Acme Corp"));
        assert!(WildcardMatcher::new("", true).is_match("anything"));
    }

    #[test]
    fn sizes_and_rates_sort_by_value_not_unit_text() {
        let mut values = vec!["512 B", "8.54 MB", "3.00 GB", "1.50 KB", "0 B"];
        values.sort_by(|a, b| sort_compare(a, b, 1));
        assert_eq!(values, ["0 B", "512 B", "1.50 KB", "8.54 MB", "3.00 GB"]);
        let mut rates = vec!["54 B/s", "2.00 MB/s", "900 KB/s", "12 B/s"];
        rates.sort_by(|a, b| sort_compare(a, b, 1));
        assert_eq!(rates, ["12 B/s", "54 B/s", "900 KB/s", "2.00 MB/s"]);
        assert_eq!(sort_compare("512 B", "2.00 KB", -1), Ordering::Greater);
    }
    #[test]
    fn unified_integer_parsers_accept_expected_forms() {
        assert_eq!(parse_u64_prefixed_hex("0x1_000"), Some(0x1000));
        assert_eq!(parse_u64_prefixed_hex("1000"), None);
        assert_eq!(parse_u64_hex("0x10"), Some(0x10));
        assert_eq!(parse_u64_hex("10"), Some(0x10));
        assert_eq!(parse_u64_auto("0x1_0"), Some(0x10));
        assert_eq!(parse_u64_auto("1_0"), Some(10));
        assert_eq!(parse_u64_auto(""), None);
        assert_eq!(parse_i128_auto("0x10"), Some(16));
        assert_eq!(parse_i128_auto("10h"), Some(16));
        assert_eq!(parse_i128_auto("-15"), Some(-15));
    }
}
