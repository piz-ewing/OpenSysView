//! Coder 页纯计算逻辑：编码转换、算法、表达式求值、AccessMask、x86 汇编/反汇编。

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use md5::{Digest as _, Md5};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};
use std::collections::HashMap;

use crate::domain::common::{encode_hex_upper, encode_hex_upper_spaced};
use crate::domain::crypto::{
    aes_encrypt_ecb, des_encrypt_ecb, fit_key, rc4, sha3_224, sha3_256, sha3_384, sha3_512,
    triple_des_encrypt_ecb, xor_bytes,
};
use iced_x86::code_asm::{
    AsmRegister8, AsmRegister16, AsmRegister32, AsmRegister64, CodeAssembler, CodeLabel,
    registers::{gpr8, gpr16, gpr32, gpr64},
};
use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};

pub const CP_FMT: &[(usize, &str)] = &[
    (0, "无"),
    (1, "\\x"),
    (2, "0x"),
    (3, "\\u"),
    (4, ","),
    (5, "空格"),
    (6, "汇编"),
];

pub const ALG_TYPES: &[(&str, &str)] = &[
    ("Base64", "base64"),
    ("CRC32", "crc32"),
    ("MD5", "md5"),
    ("SHA1", "sha1"),
    ("SHA256", "sha256"),
    ("URL-Encode", "urlencode"),
    ("URL-Decode", "urldecode"),
    ("SHA224", "sha224"),
    ("SHA384", "sha384"),
    ("SHA512", "sha512"),
    ("SHA3-224", "sha3-224"),
    ("SHA3-256", "sha3-256"),
    ("SHA3-384", "sha3-384"),
    ("SHA3-512", "sha3-512"),
    ("AES-128", "aes-128"),
    ("AES-192", "aes-192"),
    ("AES-256", "aes-256"),
    ("DES", "des"),
    ("3DES", "3des"),
    ("RC4", "rc4"),
    ("XOR", "xor"),
];

pub const ACCESS_TYPES: &[(&str, &str)] = &[
    ("alpc", "ALPC Port"),
    ("process", "Process"),
    ("thread", "Thread"),
    ("file", "File"),
    ("key", "Key"),
    ("directory", "Directory"),
    ("section", "Section"),
    ("event", "Event"),
    ("mutant", "Mutant"),
    ("semaphore", "Semaphore"),
    ("token", "Token"),
    ("job", "Job"),
    ("desktop", "Desktop"),
    ("windowstation", "WindowStation"),
];

pub(crate) fn access_mask_type_key(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "ALPC Port" => "alpc",
        "Process" => "process",
        "Thread" => "thread",
        "File" => "file",
        "Key" => "key",
        "Directory" => "directory",
        "Section" => "section",
        "Event" => "event",
        "Mutant" | "Mutex" => "mutant",
        "Semaphore" => "semaphore",
        "Token" => "token",
        "Job" => "job",
        "Desktop" => "desktop",
        "WindowStation" => "windowstation",
        _ => return None,
    })
}

pub(crate) fn access_mask_type_index(kind: &str) -> usize {
    let key = access_mask_type_key(kind).unwrap_or("");
    ACCESS_TYPES
        .iter()
        .position(|(candidate, _)| *candidate == key)
        .unwrap_or(1)
}

pub fn parse_hex_bytes(raw: &str) -> Vec<u8> {
    let mut cleaned = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if (ch == '\\' || ch == '0')
            && chars
                .peek()
                .is_some_and(|next| *next == 'x' || *next == 'X')
        {
            chars.next();
            continue;
        }
        if ch.is_ascii_hexdigit() {
            cleaned.push(ch);
        }
    }
    if cleaned.len() % 2 == 1 {
        cleaned.pop();
    }
    hex::decode(cleaned.as_bytes()).unwrap_or_default()
}

pub fn utf16_bytes(text: &str, little: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for c in text.encode_utf16() {
        if little {
            out.push((c & 0xFF) as u8);
            out.push((c >> 8) as u8);
        } else {
            out.push((c >> 8) as u8);
            out.push((c & 0xFF) as u8);
        }
    }
    out
}

pub fn utf32_bytes(text: &str, little: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for ch in text.chars() {
        let cp = ch as u32;
        let b = [
            ((cp >> 24) & 0xFF) as u8,
            ((cp >> 16) & 0xFF) as u8,
            ((cp >> 8) & 0xFF) as u8,
            (cp & 0xFF) as u8,
        ];
        if little {
            out.extend_from_slice(&[b[3], b[2], b[1], b[0]]);
        } else {
            out.extend_from_slice(&b);
        }
    }
    out
}

pub fn utf7_bytes(text: &str) -> Vec<u8> {
    let mut out = String::new();
    let mut buf = String::new();
    let flush = |buf: &mut String, out: &mut String| {
        if buf.is_empty() {
            return;
        }
        let b = utf16_bytes(buf, false);
        let b64 = base64_encode(&b);
        let trimmed = b64.trim_end_matches('=');
        out.push('+');
        out.push_str(trimmed);
        out.push('-');
        buf.clear();
    };
    for ch in text.chars() {
        let cp = ch as u32;
        if (0x20..0x7F).contains(&cp) && ch != '+' {
            flush(&mut buf, &mut out);
            out.push(ch);
        } else if ch == '+' {
            flush(&mut buf, &mut out);
            out.push_str("+-");
        } else {
            buf.push(ch);
        }
    }
    flush(&mut buf, &mut out);
    out.bytes().map(|b| b & 0x7F).collect()
}

pub fn format_bytes(bytes: &[u8], fmt: usize, width: usize, radix: usize) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let width = width.max(1);
    let mut units: Vec<u64> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let end = (i + width).min(bytes.len());
        let mut val: u64 = 0;
        for (j, b) in bytes[i..end].iter().enumerate() {
            val |= (*b as u64) << (8 * j);
        }
        units.push(val);
        i += width;
    }
    let hw = width * 2;
    if radix == 1 {
        return units
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(" ");
    }
    if radix == 2 {
        return units
            .iter()
            .map(|v| format!("{v:o}"))
            .collect::<Vec<_>>()
            .join(" ");
    }
    let hx = |v: u64, pad: usize| format!("{v:0pad$X}", pad = pad);
    match fmt {
        1 => units
            .iter()
            .map(|v| format!("\\x{}", hx(*v, hw)))
            .collect::<Vec<_>>()
            .join(""),
        2 => units
            .iter()
            .map(|v| format!("0x{}", hx(*v, hw)))
            .collect::<Vec<_>>()
            .join(" "),
        3 => units
            .iter()
            .map(|v| format!("\\u{}", hx(*v, hw.max(4))))
            .collect::<Vec<_>>()
            .join(""),
        4 => units
            .iter()
            .map(|v| hx(*v, hw))
            .collect::<Vec<_>>()
            .join(","),
        5 => units
            .iter()
            .map(|v| hx(*v, hw))
            .collect::<Vec<_>>()
            .join(" "),
        6 => format!(
            "db {}",
            units
                .iter()
                .map(|v| format!("0x{}", hx(*v, hw)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        _ => units
            .iter()
            .map(|v| hx(*v, hw))
            .collect::<Vec<_>>()
            .join(""),
    }
}

fn base64_encode(bytes: &[u8]) -> String {
    BASE64_STANDARD.encode(bytes)
}

fn crc32(bytes: &[u8]) -> String {
    format!("{:08X}", crc32fast::hash(bytes))
}

fn md5(bytes: &[u8]) -> String {
    encode_hex_upper(&Md5::digest(bytes))
}

const URL_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

fn url_encode(text: &str) -> String {
    utf8_percent_encode(text, URL_ENCODE_SET).to_string()
}

fn url_decode(text: &str) -> String {
    percent_decode_str(text).decode_utf8_lossy().into_owned()
}

pub fn alg_update(kind: usize, mode: usize, raw: &str, key: &str) -> String {
    let bytes = if mode == 1 {
        parse_hex_bytes(raw)
    } else {
        raw.as_bytes().to_vec()
    };
    let hex_out = |b: &[u8]| encode_hex_upper(b);
    match kind {
        0 => base64_encode(&bytes),
        1 => crc32(&bytes),
        2 => md5(&bytes),
        3 => {
            let mut h = Sha1::new();
            h.update(&bytes);
            hex_out(&h.finalize())
        }
        4 => {
            let mut h = Sha256::new();
            h.update(&bytes);
            hex_out(&h.finalize())
        }
        5 => {
            let text = if mode == 1 {
                String::from_utf8_lossy(&bytes).to_string()
            } else {
                raw.to_owned()
            };
            url_encode(&text)
        }
        6 => {
            let text = if mode == 1 {
                String::from_utf8_lossy(&bytes).to_string()
            } else {
                raw.to_owned()
            };
            url_decode(&text)
        }
        7 => {
            let mut h = Sha224::new();
            h.update(&bytes);
            hex_out(&h.finalize())
        }
        8 => {
            let mut h = Sha384::new();
            h.update(&bytes);
            hex_out(&h.finalize())
        }
        9 => {
            let mut h = Sha512::new();
            h.update(&bytes);
            hex_out(&h.finalize())
        }
        10 => hex_out(&sha3_224(&bytes)),
        11 => hex_out(&sha3_256(&bytes)),
        12 => hex_out(&sha3_384(&bytes)),
        13 => hex_out(&sha3_512(&bytes)),
        14..=20 => {
            if key.is_empty() {
                return "key cannot be empty".to_string();
            }
            let key_bytes = key.as_bytes();
            match kind {
                14 => hex_out(&aes_encrypt_ecb(&fit_key(key_bytes, 16), &bytes)),
                15 => hex_out(&aes_encrypt_ecb(&fit_key(key_bytes, 24), &bytes)),
                16 => hex_out(&aes_encrypt_ecb(&fit_key(key_bytes, 32), &bytes)),
                17 => {
                    let mut fitted = [0u8; 8];
                    fitted.copy_from_slice(&fit_key(key_bytes, 8));
                    hex_out(&des_encrypt_ecb(&fitted, &bytes))
                }
                18 => {
                    let mut fitted = [0u8; 24];
                    fitted.copy_from_slice(&fit_key(key_bytes, 24));
                    hex_out(&triple_des_encrypt_ecb(&fitted, &bytes))
                }
                19 => hex_out(&rc4(&bytes, key_bytes)),
                _ => hex_out(&xor_bytes(&bytes, key_bytes)),
            }
        }
        _ => String::new(),
    }
}

#[derive(Clone, Copy)]
enum Num {
    I(i128),
    F(f64),
}

impl Num {
    fn as_f(self) -> f64 {
        match self {
            Num::I(v) => v as f64,
            Num::F(v) => v,
        }
    }
    fn as_i(self) -> i128 {
        match self {
            Num::I(v) => v,
            Num::F(v) => v as i128,
        }
    }
}

struct ExprParser {
    chars: Vec<char>,
    pos: usize,
    use_float: bool,
}

impl ExprParser {
    fn skip(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&mut self) -> Option<char> {
        self.skip();
        self.chars.get(self.pos).copied()
    }
    fn starts_with(&self, s: &str) -> bool {
        let sc: Vec<char> = s.chars().collect();
        if self.pos + sc.len() > self.chars.len() {
            return false;
        }
        self.chars[self.pos..self.pos + sc.len()] == sc[..]
    }
    fn parse_or(&mut self) -> Result<Num, String> {
        let mut v = self.parse_xor()?;
        loop {
            if self.peek() != Some('|') {
                break;
            }
            self.pos += 1;
            let r = self.parse_xor()?;
            v = if self.use_float {
                Num::F((v.as_f() as i64 | r.as_f() as i64) as f64)
            } else {
                Num::I(v.as_i() | r.as_i())
            };
        }
        Ok(v)
    }
    fn parse_xor(&mut self) -> Result<Num, String> {
        let mut v = self.parse_and()?;
        loop {
            if self.peek() != Some('^') {
                break;
            }
            self.pos += 1;
            let r = self.parse_and()?;
            v = if self.use_float {
                Num::F((v.as_f() as i64 ^ r.as_f() as i64) as f64)
            } else {
                Num::I(v.as_i() ^ r.as_i())
            };
        }
        Ok(v)
    }
    fn parse_and(&mut self) -> Result<Num, String> {
        let mut v = self.parse_shift()?;
        loop {
            if self.peek() != Some('&') {
                break;
            }
            self.pos += 1;
            let r = self.parse_shift()?;
            v = if self.use_float {
                Num::F((v.as_f() as i64 & r.as_f() as i64) as f64)
            } else {
                Num::I(v.as_i() & r.as_i())
            };
        }
        Ok(v)
    }
    fn parse_shift(&mut self) -> Result<Num, String> {
        let mut v = self.parse_add()?;
        loop {
            self.skip();
            let left = self.starts_with("<<");
            let right = self.starts_with(">>");
            if !left && !right {
                break;
            }
            self.pos += 2;
            let r = self.parse_add()?;
            v = if self.use_float {
                let a = v.as_f();
                let b = r.as_f();
                Num::F(if left {
                    a * 2f64.powf(b)
                } else {
                    (a / 2f64.powf(b)).floor()
                })
            } else {
                let a = v.as_i();
                let b = r.as_i() as u32;
                Num::I(if left { a << b } else { a >> b })
            };
        }
        Ok(v)
    }
    fn parse_add(&mut self) -> Result<Num, String> {
        let mut v = self.parse_mul()?;
        loop {
            let op = self.peek();
            if op != Some('+') && op != Some('-') {
                break;
            }
            self.pos += 1;
            let r = self.parse_mul()?;
            v = if self.use_float {
                Num::F(if op == Some('+') {
                    v.as_f() + r.as_f()
                } else {
                    v.as_f() - r.as_f()
                })
            } else {
                Num::I(if op == Some('+') {
                    v.as_i() + r.as_i()
                } else {
                    v.as_i() - r.as_i()
                })
            };
        }
        Ok(v)
    }
    fn parse_mul(&mut self) -> Result<Num, String> {
        let mut v = self.parse_unary()?;
        loop {
            let op = self.peek();
            if op != Some('*') && op != Some('/') && op != Some('%') {
                break;
            }
            self.pos += 1;
            let r = self.parse_unary()?;
            if self.use_float {
                let a = v.as_f();
                let b = r.as_f();
                v = Num::F(match op {
                    Some('*') => a * b,
                    Some('/') => a / b,
                    _ => a % b,
                });
            } else {
                let a = v.as_i();
                let b = r.as_i();
                v = match op {
                    Some('*') => Num::I(a * b),
                    Some('/') => {
                        if b == 0 {
                            return Err("division by zero".to_string());
                        }
                        Num::I(a / b)
                    }
                    _ => Num::I(a % b),
                };
            }
        }
        Ok(v)
    }
    fn parse_unary(&mut self) -> Result<Num, String> {
        self.skip();
        match self.chars.get(self.pos).copied() {
            Some('+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some('-') => {
                self.pos += 1;
                let v = self.parse_unary()?;
                Ok(if self.use_float {
                    Num::F(-v.as_f())
                } else {
                    Num::I(-v.as_i())
                })
            }
            Some('~') => {
                self.pos += 1;
                let v = self.parse_unary()?;
                Ok(if self.use_float {
                    Num::F((!(v.as_f() as i64)) as f64)
                } else {
                    Num::I(!v.as_i())
                })
            }
            _ => self.parse_primary(),
        }
    }
    fn parse_primary(&mut self) -> Result<Num, String> {
        self.skip();
        let Some(c) = self.chars.get(self.pos).copied() else {
            return Err("incomplete expression".to_string());
        };
        if c == '(' {
            self.pos += 1;
            let v = self.parse_or()?;
            self.skip();
            if self.chars.get(self.pos) != Some(&')') {
                return Err("missing operand".to_string());
            }
            self.pos += 1;
            return Ok(v);
        }
        let rest: String = self.chars[self.pos..].iter().collect();
        let lower = rest.to_ascii_lowercase();
        if lower.starts_with("0x") {
            let digits: String = rest[2..]
                .chars()
                .take_while(|ch| ch.is_ascii_hexdigit())
                .collect();
            if !digits.is_empty() {
                self.pos += 2 + digits.len();
                let v = i128::from_str_radix(&digits, 16)
                    .map_err(|_| "numeric overflow".to_string())?;
                return Ok(if self.use_float {
                    Num::F(v as f64)
                } else {
                    Num::I(v)
                });
            }
        }
        if lower.starts_with("0n") {
            let digits: String = rest[2..]
                .chars()
                .take_while(|ch| ch.is_ascii_digit())
                .collect();
            if !digits.is_empty() {
                self.pos += 2 + digits.len();
                let v: i128 = digits.parse().map_err(|_| "numeric overflow".to_string())?;
                return Ok(if self.use_float {
                    Num::F(v as f64)
                } else {
                    Num::I(v)
                });
            }
        }
        if lower.starts_with("0t") {
            let digits: String = rest[2..]
                .chars()
                .take_while(|ch| ('0'..='7').contains(ch))
                .collect();
            if !digits.is_empty() {
                self.pos += 2 + digits.len();
                let v =
                    i128::from_str_radix(&digits, 8).map_err(|_| "numeric overflow".to_string())?;
                return Ok(if self.use_float {
                    Num::F(v as f64)
                } else {
                    Num::I(v)
                });
            }
        }
        if lower.starts_with("0y") {
            let digits: String = rest[2..]
                .chars()
                .take_while(|ch| *ch == '0' || *ch == '1')
                .collect();
            if !digits.is_empty() {
                self.pos += 2 + digits.len();
                let v =
                    i128::from_str_radix(&digits, 2).map_err(|_| "numeric overflow".to_string())?;
                return Ok(if self.use_float {
                    Num::F(v as f64)
                } else {
                    Num::I(v)
                });
            }
        }
        let hex_digits: String = rest
            .chars()
            .take_while(|ch| ch.is_ascii_hexdigit())
            .collect();
        if !hex_digits.is_empty() {
            if let Some(next) = rest[hex_digits.len()..].chars().next() {
                if next == 'h' || next == 'H' {
                    self.pos += hex_digits.len() + 1;
                    let v = i128::from_str_radix(&hex_digits, 16)
                        .map_err(|_| "numeric overflow".to_string())?;
                    return Ok(if self.use_float {
                        Num::F(v as f64)
                    } else {
                        Num::I(v)
                    });
                }
            }
        }
        let num: String = rest
            .chars()
            .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
            .collect();
        if num.is_empty() {
            return Err(format!(
                "{}: {}",
                "cannot parse",
                &rest[..rest.len().min(8)]
            ));
        }
        self.pos += num.len();
        if self.use_float {
            let v: f64 = num
                .parse()
                .map_err(|_| format!("{}: {num}", "cannot parse"))?;
            Ok(Num::F(v))
        } else {
            let v: i128 = num
                .parse::<i128>()
                .or_else(|_| num.parse::<f64>().map(|f| f as i128))
                .map_err(|_| format!("{}: {num}", "cannot parse"))?;
            Ok(Num::I(v))
        }
    }
}

fn eval_expr(expr: &str, use_float: bool) -> Result<Num, String> {
    let mut p = ExprParser {
        chars: expr.chars().collect(),
        pos: 0,
        use_float,
    };
    let v = p.parse_or()?;
    p.skip();
    if p.pos < p.chars.len() {
        let rest: String = p.chars[p.pos..].iter().take(8).collect();
        return Err(format!("{}: {rest}", "unexpected character"));
    }
    Ok(v)
}

fn float_hex(num: f64, bytes: usize, be: bool) -> String {
    let arr: Vec<u8> = if bytes == 4 {
        if be {
            (num as f32).to_be_bytes().to_vec()
        } else {
            (num as f32).to_le_bytes().to_vec()
        }
    } else if be {
        num.to_be_bytes().to_vec()
    } else {
        num.to_le_bytes().to_vec()
    };
    encode_hex_upper_spaced(&arr)
}

pub fn compute_math(
    expr: &str,
    size: usize,
    signed: bool,
    endian_be: bool,
    pretty: bool,
    pad0: bool,
) -> Option<Vec<(String, String)>> {
    let expr = expr.trim();
    if expr.is_empty() {
        return None;
    }
    let use_float = expr.contains('.') || expr.contains('/');
    let val = match eval_expr(expr, use_float) {
        Ok(v) => v,
        Err(e) => {
            return Some(vec![
                ("Result".to_string(), format!("{}: {e}", "Error")),
                ("HEX".into(), String::new()),
                ("DEC".into(), String::new()),
                ("OCT".into(), String::new()),
                ("BIN".into(), String::new()),
                ("FLOAT".into(), String::new()),
                ("DOUBLE".into(), String::new()),
                ("CHAR".into(), String::new()),
                ("MISC".into(), String::new()),
            ]);
        }
    };
    let bits: u32 = match size {
        0 => 8,
        1 => 16,
        2 => 32,
        3 => 64,
        _ => 128,
    };
    let nbytes = (bits / 8) as usize;
    let modv: u128 = 1u128 << bits;
    let big: i128 = if use_float {
        let f = val.as_f();
        if f.is_finite() { f.trunc() as i128 } else { 0 }
    } else {
        val.as_i()
    };
    let u: u128 = (((big as u128) % modv) + modv) % modv;
    let half: u128 = 1u128 << (bits - 1);
    let signed_val: i128 = if u >= half {
        (u as i128) - (modv as i128)
    } else {
        u as i128
    };
    let show_val: i128 = if signed { signed_val } else { u as i128 };
    let mut arr: Vec<u8> = Vec::with_capacity(nbytes);
    let mut tmp = u;
    for _ in 0..nbytes {
        arr.push((tmp & 0xFF) as u8);
        tmp >>= 8;
    }
    let out_arr: Vec<u8> = if endian_be {
        arr.iter().rev().copied().collect()
    } else {
        arr
    };
    let mut hex_str = if pretty {
        encode_hex_upper_spaced(&out_arr)
    } else {
        encode_hex_upper(&out_arr)
    };
    if pad0 && !pretty && hex_str.len() < nbytes * 2 {
        hex_str = format!("{:0>width$}", hex_str, width = nbytes * 2);
    }
    let res = if use_float {
        val.as_f().to_string()
    } else {
        show_val.to_string()
    };
    let abs: u128 = if show_val < 0 {
        (-show_val) as u128
    } else {
        show_val as u128
    };
    let sign = if show_val < 0 { "-" } else { "" };
    let fnum = val.as_f();
    let ch = if u > 0 && u < 0x110000 {
        char::from_u32(u as u32)
            .filter(|c| !c.is_control())
            .map(|c| c.to_string())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let misc = format!(
        "{bits} bits / {nbytes} bytes / {} digits",
        abs.to_string().len()
    );
    Some(vec![
        ("Result".to_string(), res),
        ("HEX".into(), hex_str),
        ("DEC".into(), show_val.to_string()),
        ("OCT".into(), format!("{sign}{abs:o}")),
        ("BIN".into(), format!("{sign}{abs:b}")),
        ("FLOAT".into(), float_hex(fnum, 4, endian_be)),
        ("DOUBLE".into(), float_hex(fnum, 8, endian_be)),
        ("CHAR".into(), ch),
        ("MISC".into(), misc),
    ])
}

pub fn access_mask_update(mask_raw: &str, flags: &[(String, u64)]) -> String {
    let raw = mask_raw.trim();
    if raw.is_empty() {
        return String::new();
    }
    let clean = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw)
        .trim_end_matches('h')
        .trim_end_matches('H');
    let mask: u64 = if !clean.is_empty() && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        u64::from_str_radix(clean, 16).unwrap_or(0)
    } else {
        match raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => return "invalid access mask".to_string(),
        }
    };
    let mut lines = Vec::new();
    let mut remaining = mask;
    for (name, val) in flags {
        if name.ends_with("ALL_ACCESS") {
            continue;
        }
        let bv = *val;
        if bv != 0 && (mask & bv) == bv {
            lines.push(format!("0x{bv:08X}  {name}"));
            remaining &= !bv;
        }
    }
    if remaining != 0 {
        lines.push(format!("0x{remaining:08X}  ({})", "unmatched bits"));
    }
    lines.join("\n")
}

pub fn asm_format(bytes: &[u8], fmt: usize) -> String {
    match fmt {
        1 => encode_hex_upper_spaced(bytes),
        2 => encode_hex_upper(bytes)
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| format!("\\x{}", std::str::from_utf8(pair).unwrap_or_default()))
            .collect(),
        _ => encode_hex_upper(bytes),
    }
}

fn parse_imm(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok().map(|v| v as i64);
    }
    if let Some(hex) = t.strip_prefix("-0x").or_else(|| t.strip_prefix("-0X")) {
        let value = u64::from_str_radix(hex, 16).ok()?;
        return Some((value as i64).wrapping_neg());
    }
    if let Some(bin) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        return u64::from_str_radix(bin, 2).ok().map(|v| v as i64);
    }
    t.parse::<i64>().ok()
}

fn x86_bitness(arch: usize) -> Option<u32> {
    match arch {
        0 => Some(64),
        1 => Some(32),
        2 => Some(16),
        _ => None,
    }
}

fn unsupported_arch_error() -> String {
    "unsupported architecture".to_string()
}

#[derive(Clone, Copy)]
enum AsmOperand {
    R8(AsmRegister8),
    R16(AsmRegister16),
    R32(AsmRegister32),
    R64(AsmRegister64),
    Imm(i64),
}

fn parse_register(name: &str) -> Option<AsmOperand> {
    let name = name.trim().to_ascii_lowercase();
    let regs8: [(&str, AsmRegister8); 20] = [
        ("al", gpr8::al),
        ("cl", gpr8::cl),
        ("dl", gpr8::dl),
        ("bl", gpr8::bl),
        ("ah", gpr8::ah),
        ("ch", gpr8::ch),
        ("dh", gpr8::dh),
        ("bh", gpr8::bh),
        ("spl", gpr8::spl),
        ("bpl", gpr8::bpl),
        ("sil", gpr8::sil),
        ("dil", gpr8::dil),
        ("r8b", gpr8::r8b),
        ("r9b", gpr8::r9b),
        ("r10b", gpr8::r10b),
        ("r11b", gpr8::r11b),
        ("r12b", gpr8::r12b),
        ("r13b", gpr8::r13b),
        ("r14b", gpr8::r14b),
        ("r15b", gpr8::r15b),
    ];
    if let Some((_, reg)) = regs8.iter().find(|(reg_name, _)| *reg_name == name) {
        return Some(AsmOperand::R8(*reg));
    }
    let regs16: [(&str, AsmRegister16); 16] = [
        ("ax", gpr16::ax),
        ("cx", gpr16::cx),
        ("dx", gpr16::dx),
        ("bx", gpr16::bx),
        ("sp", gpr16::sp),
        ("bp", gpr16::bp),
        ("si", gpr16::si),
        ("di", gpr16::di),
        ("r8w", gpr16::r8w),
        ("r9w", gpr16::r9w),
        ("r10w", gpr16::r10w),
        ("r11w", gpr16::r11w),
        ("r12w", gpr16::r12w),
        ("r13w", gpr16::r13w),
        ("r14w", gpr16::r14w),
        ("r15w", gpr16::r15w),
    ];
    if let Some((_, reg)) = regs16.iter().find(|(reg_name, _)| *reg_name == name) {
        return Some(AsmOperand::R16(*reg));
    }
    let regs32: [(&str, AsmRegister32); 16] = [
        ("eax", gpr32::eax),
        ("ecx", gpr32::ecx),
        ("edx", gpr32::edx),
        ("ebx", gpr32::ebx),
        ("esp", gpr32::esp),
        ("ebp", gpr32::ebp),
        ("esi", gpr32::esi),
        ("edi", gpr32::edi),
        ("r8d", gpr32::r8d),
        ("r9d", gpr32::r9d),
        ("r10d", gpr32::r10d),
        ("r11d", gpr32::r11d),
        ("r12d", gpr32::r12d),
        ("r13d", gpr32::r13d),
        ("r14d", gpr32::r14d),
        ("r15d", gpr32::r15d),
    ];
    if let Some((_, reg)) = regs32.iter().find(|(reg_name, _)| *reg_name == name) {
        return Some(AsmOperand::R32(*reg));
    }
    let regs64: [(&str, AsmRegister64); 16] = [
        ("rax", gpr64::rax),
        ("rcx", gpr64::rcx),
        ("rdx", gpr64::rdx),
        ("rbx", gpr64::rbx),
        ("rsp", gpr64::rsp),
        ("rbp", gpr64::rbp),
        ("rsi", gpr64::rsi),
        ("rdi", gpr64::rdi),
        ("r8", gpr64::r8),
        ("r9", gpr64::r9),
        ("r10", gpr64::r10),
        ("r11", gpr64::r11),
        ("r12", gpr64::r12),
        ("r13", gpr64::r13),
        ("r14", gpr64::r14),
        ("r15", gpr64::r15),
    ];
    regs64
        .iter()
        .find(|(reg_name, _)| *reg_name == name)
        .map(|(_, reg)| AsmOperand::R64(*reg))
}

fn parse_operand(text: &str) -> Option<AsmOperand> {
    parse_register(text).or_else(|| parse_imm(text).map(AsmOperand::Imm))
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.trim().chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_alphabetic() || first == '_' || first == '.')
        && chars.all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '.')
}

fn line_label(
    assembler: &mut CodeAssembler,
    labels: &mut HashMap<String, CodeLabel>,
    name: &str,
) -> CodeLabel {
    let key = name.trim().to_ascii_lowercase();
    if let Some(label) = labels.get(&key) {
        return *label;
    }
    let label = assembler.create_label();
    labels.insert(key, label);
    label
}

fn compile_error(line: usize) -> String {
    format!("compile error at line {line}")
}

macro_rules! emit_indirect_branch {
    ($assembler:expr, $labels:expr, $method:ident, $operand:expr) => {{
        let operand: &str = $operand;
        if let Some(reg) = parse_register(operand) {
            match reg {
                AsmOperand::R16(r) => {
                    $assembler.$method(r).map_err(|_| ())?;
                }
                AsmOperand::R32(r) => {
                    $assembler.$method(r).map_err(|_| ())?;
                }
                AsmOperand::R64(r) => {
                    $assembler.$method(r).map_err(|_| ())?;
                }
                _ => return Err(()),
            }
        } else if let Some(addr) = parse_imm(operand).and_then(|value| u64::try_from(value).ok()) {
            $assembler.$method(addr).map_err(|_| ())?;
        } else if is_identifier(operand) {
            let label = line_label($assembler, $labels, operand);
            $assembler.$method(label).map_err(|_| ())?;
        } else {
            return Err(());
        }
        Ok(())
    }};
}

macro_rules! emit_branch {
    ($assembler:expr, $labels:expr, $method:ident, $operand:expr) => {{
        let operand: &str = $operand;
        if let Some(addr) = parse_imm(operand).and_then(|value| u64::try_from(value).ok()) {
            $assembler.$method(addr).map_err(|_| ())?;
        } else if is_identifier(operand) {
            let label = line_label($assembler, $labels, operand);
            $assembler.$method(label).map_err(|_| ())?;
        } else {
            return Err(());
        }
        Ok(())
    }};
}

macro_rules! emit_binary {
    ($assembler:expr, $method:ident, $op0:expr, $op1:expr) => {{
        match ($op0, $op1) {
            (AsmOperand::R8(x), AsmOperand::R8(y)) => $assembler.$method(x, y).map_err(|_| ())?,
            (AsmOperand::R16(x), AsmOperand::R16(y)) => $assembler.$method(x, y).map_err(|_| ())?,
            (AsmOperand::R32(x), AsmOperand::R32(y)) => $assembler.$method(x, y).map_err(|_| ())?,
            (AsmOperand::R64(x), AsmOperand::R64(y)) => $assembler.$method(x, y).map_err(|_| ())?,
            (AsmOperand::R8(x), AsmOperand::Imm(v)) => {
                let imm = i32::try_from(v).map_err(|_| ())?;
                $assembler.$method(x, imm).map_err(|_| ())?;
            }
            (AsmOperand::R16(x), AsmOperand::Imm(v)) => {
                let imm = i32::try_from(v).map_err(|_| ())?;
                $assembler.$method(x, imm).map_err(|_| ())?;
            }
            (AsmOperand::R32(x), AsmOperand::Imm(v)) => {
                let imm = i32::try_from(v).map_err(|_| ())?;
                $assembler.$method(x, imm).map_err(|_| ())?;
            }
            (AsmOperand::R64(x), AsmOperand::Imm(v)) => {
                let imm = i32::try_from(v).map_err(|_| ())?;
                $assembler.$method(x, imm).map_err(|_| ())?;
            }
            _ => return Err(()),
        }
    }};
}

macro_rules! emit_shift {
    ($assembler:expr, $method:ident, $operand:expr, $imm:expr) => {{
        let imm = match $imm {
            AsmOperand::Imm(value) => i32::try_from(value).map_err(|_| ())?,
            _ => return Err(()),
        };
        match $operand {
            AsmOperand::R8(x) => $assembler.$method(x, imm).map_err(|_| ())?,
            AsmOperand::R16(x) => $assembler.$method(x, imm).map_err(|_| ())?,
            AsmOperand::R32(x) => $assembler.$method(x, imm).map_err(|_| ())?,
            AsmOperand::R64(x) => $assembler.$method(x, imm).map_err(|_| ())?,
            _ => return Err(()),
        }
    }};
}

macro_rules! emit_unary {
    ($assembler:expr, $method:ident, $operand:expr) => {{
        match $operand {
            AsmOperand::R8(x) => $assembler.$method(x).map_err(|_| ())?,
            AsmOperand::R16(x) => $assembler.$method(x).map_err(|_| ())?,
            AsmOperand::R32(x) => $assembler.$method(x).map_err(|_| ())?,
            AsmOperand::R64(x) => $assembler.$method(x).map_err(|_| ())?,
            _ => return Err(()),
        }
    }};
}

fn encode_asm_instruction(
    assembler: &mut CodeAssembler,
    labels: &mut HashMap<String, CodeLabel>,
    mnemonic: &str,
    operand_text: &str,
) -> Result<(), ()> {
    let raw_ops: Vec<&str> = if operand_text.trim().is_empty() {
        Vec::new()
    } else {
        operand_text.split(',').map(str::trim).collect()
    };
    if raw_ops.is_empty() {
        match mnemonic {
            "ret" => assembler.ret().map_err(|_| ())?,
            "nop" => assembler.nop().map_err(|_| ())?,
            "int3" => assembler.int3().map_err(|_| ())?,
            "leave" => assembler.leave().map_err(|_| ())?,
            "hlt" => assembler.hlt().map_err(|_| ())?,
            "clc" => assembler.clc().map_err(|_| ())?,
            "stc" => assembler.stc().map_err(|_| ())?,
            "cld" => assembler.cld().map_err(|_| ())?,
            "std" => assembler.std().map_err(|_| ())?,
            "pause" => assembler.pause().map_err(|_| ())?,
            "syscall" => assembler.syscall().map_err(|_| ())?,
            _ => return Err(()),
        }
        return Ok(());
    }
    if raw_ops.len() != 1
        && matches!(
            mnemonic,
            "jmp"
                | "call"
                | "je"
                | "jz"
                | "jne"
                | "jnz"
                | "ja"
                | "jae"
                | "jb"
                | "jbe"
                | "jg"
                | "jge"
                | "jl"
                | "jle"
                | "js"
                | "jns"
                | "jo"
                | "jno"
                | "jp"
                | "jnp"
        )
    {
        return Err(());
    }
    match mnemonic {
        "jmp" => return emit_indirect_branch!(assembler, labels, jmp, raw_ops[0]),
        "call" => return emit_indirect_branch!(assembler, labels, call, raw_ops[0]),
        "je" => return emit_branch!(assembler, labels, je, raw_ops[0]),
        "jz" => return emit_branch!(assembler, labels, jz, raw_ops[0]),
        "jne" => return emit_branch!(assembler, labels, jne, raw_ops[0]),
        "jnz" => return emit_branch!(assembler, labels, jnz, raw_ops[0]),
        "ja" => return emit_branch!(assembler, labels, ja, raw_ops[0]),
        "jae" => return emit_branch!(assembler, labels, jae, raw_ops[0]),
        "jb" => return emit_branch!(assembler, labels, jb, raw_ops[0]),
        "jbe" => return emit_branch!(assembler, labels, jbe, raw_ops[0]),
        "jg" => return emit_branch!(assembler, labels, jg, raw_ops[0]),
        "jge" => return emit_branch!(assembler, labels, jge, raw_ops[0]),
        "jl" => return emit_branch!(assembler, labels, jl, raw_ops[0]),
        "jle" => return emit_branch!(assembler, labels, jle, raw_ops[0]),
        "js" => return emit_branch!(assembler, labels, js, raw_ops[0]),
        "jns" => return emit_branch!(assembler, labels, jns, raw_ops[0]),
        "jo" => return emit_branch!(assembler, labels, jo, raw_ops[0]),
        "jno" => return emit_branch!(assembler, labels, jno, raw_ops[0]),
        "jp" => return emit_branch!(assembler, labels, jp, raw_ops[0]),
        "jnp" => return emit_branch!(assembler, labels, jnp, raw_ops[0]),
        _ => {}
    }
    let ops: Vec<AsmOperand> = raw_ops
        .iter()
        .map(|text| parse_operand(text).ok_or(()))
        .collect::<Result<_, _>>()?;
    let expected_operands = match mnemonic {
        "mov" | "add" | "sub" | "xor" | "and" | "or" | "cmp" | "test" | "shl" | "shr" => 2,
        "inc" | "dec" | "neg" | "not" | "mul" | "div" | "idiv" | "push" | "pop" => 1,
        _ => ops.len(),
    };
    if ops.len() != expected_operands {
        return Err(());
    }
    match mnemonic {
        "mov" => {
            if ops.len() != 2 {
                return Err(());
            }
            match (ops[0], ops[1]) {
                (AsmOperand::R8(x), AsmOperand::R8(y)) => assembler.mov(x, y).map_err(|_| ())?,
                (AsmOperand::R16(x), AsmOperand::R16(y)) => assembler.mov(x, y).map_err(|_| ())?,
                (AsmOperand::R32(x), AsmOperand::R32(y)) => assembler.mov(x, y).map_err(|_| ())?,
                (AsmOperand::R64(x), AsmOperand::R64(y)) => assembler.mov(x, y).map_err(|_| ())?,
                (AsmOperand::R8(x), AsmOperand::Imm(v)) => {
                    let imm = i32::try_from(v).map_err(|_| ())?;
                    assembler.mov(x, imm).map_err(|_| ())?;
                }
                (AsmOperand::R16(x), AsmOperand::Imm(v)) => {
                    let imm = i32::try_from(v).map_err(|_| ())?;
                    assembler.mov(x, imm).map_err(|_| ())?;
                }
                (AsmOperand::R32(x), AsmOperand::Imm(v)) => {
                    let imm = i32::try_from(v).map_err(|_| ())?;
                    assembler.mov(x, imm).map_err(|_| ())?;
                }
                (AsmOperand::R64(x), AsmOperand::Imm(v)) => {
                    assembler.mov(x, v).map_err(|_| ())?;
                }
                _ => return Err(()),
            }
        }
        "add" => emit_binary!(assembler, add, ops[0], ops[1]),
        "sub" => emit_binary!(assembler, sub, ops[0], ops[1]),
        "xor" => emit_binary!(assembler, xor, ops[0], ops[1]),
        "and" => emit_binary!(assembler, and, ops[0], ops[1]),
        "or" => emit_binary!(assembler, or, ops[0], ops[1]),
        "cmp" => emit_binary!(assembler, cmp, ops[0], ops[1]),
        "test" => emit_binary!(assembler, test, ops[0], ops[1]),
        "shl" => emit_shift!(assembler, shl, ops[0], ops[1]),
        "shr" => emit_shift!(assembler, shr, ops[0], ops[1]),
        "inc" => emit_unary!(assembler, inc, ops[0]),
        "dec" => emit_unary!(assembler, dec, ops[0]),
        "neg" => emit_unary!(assembler, neg, ops[0]),
        "not" => emit_unary!(assembler, not, ops[0]),
        "mul" => emit_unary!(assembler, mul, ops[0]),
        "div" => emit_unary!(assembler, div, ops[0]),
        "idiv" => emit_unary!(assembler, idiv, ops[0]),
        "push" => match ops[0] {
            AsmOperand::R16(r) => assembler.push(r).map_err(|_| ())?,
            AsmOperand::R32(r) => assembler.push(r).map_err(|_| ())?,
            AsmOperand::R64(r) => assembler.push(r).map_err(|_| ())?,
            AsmOperand::Imm(v) => {
                let imm = i32::try_from(v).map_err(|_| ())?;
                assembler.push(imm).map_err(|_| ())?;
            }
            _ => return Err(()),
        },
        "pop" => match ops[0] {
            AsmOperand::R16(r) => assembler.pop(r).map_err(|_| ())?,
            AsmOperand::R32(r) => assembler.pop(r).map_err(|_| ())?,
            AsmOperand::R64(r) => assembler.pop(r).map_err(|_| ())?,
            _ => return Err(()),
        },
        _ => return Err(()),
    }
    Ok(())
}

pub fn assemble(input: &str, fmt: usize, arch: usize) -> Result<String, String> {
    let bitness = x86_bitness(arch).ok_or_else(unsupported_arch_error)?;
    let mut assembler = CodeAssembler::new(bitness).map_err(|_| unsupported_arch_error())?;
    let mut labels: HashMap<String, CodeLabel> = HashMap::new();
    let lines: Vec<&str> = input.lines().collect();
    for (line_index, raw) in lines.iter().enumerate() {
        let line_no = line_index + 1;
        let mut line = raw.split(';').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(colon) = line.find(':') {
            let label_name = line[..colon].trim();
            if !label_name.is_empty() && is_identifier(label_name) {
                let mut label = line_label(&mut assembler, &mut labels, label_name);
                assembler
                    .set_label(&mut label)
                    .map_err(|_| compile_error(line_no))?;
                line = line[colon + 1..].trim();
                if line.is_empty() {
                    continue;
                }
            }
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let mnemonic = parts.next().unwrap_or("").to_ascii_lowercase();
        if mnemonic.is_empty() {
            continue;
        }
        let operand_text = parts.next().unwrap_or("").trim();
        encode_asm_instruction(&mut assembler, &mut labels, &mnemonic, operand_text)
            .map_err(|_| compile_error(line_no))?;
    }
    let bytes = assembler
        .assemble(0)
        .map_err(|_| compile_error(lines.len().max(1)))?;
    Ok(asm_format(&bytes, fmt))
}

pub fn disassemble(output: &str, arch: usize) -> Result<String, String> {
    let bitness = x86_bitness(arch).ok_or_else(unsupported_arch_error)?;
    let bytes = parse_hex_bytes(output);
    if bytes.is_empty() {
        return Ok(String::new());
    }
    let mut decoder = Decoder::with_ip(bitness, &bytes, 0, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    formatter
        .options_mut()
        .set_space_after_operand_separator(true);
    formatter.options_mut().set_uppercase_hex(false);
    formatter
        .options_mut()
        .set_small_hex_numbers_in_decimal(false);
    formatter.options_mut().set_hex_prefix("0x");
    formatter.options_mut().set_hex_suffix("");
    let mut lines = Vec::new();
    while decoder.can_decode() {
        let instruction = decoder.decode();
        let mut text = String::new();
        formatter.format(&instruction, &mut text);
        lines.push(text);
    }
    Ok(lines.join("\n"))
}
