//! 内存搜索：统一复用 `sys_ops::with_memory` 作用域读取；进程/内核只决定搜索目标范围，
//! 匹配算法、分块读取和结果合并共用同一条路径。

use crate::application::error::{AppError, BackendError, KernelError, ValidationError};
use crate::windows::Handle;
use crate::windows::kernel::sys_ops::{MemAccess, MemoryView, with_memory};
use cpui::t;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS,
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQueryEx,
};
use windows_sys::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

#[derive(Clone, Debug)]
pub enum MemorySearchTarget {
    Processes {
        all_processes: bool,
        pid_list: String,
    },
    KernelRange {
        start: String,
        end: String,
    },
}

/// 搜索请求：内存读取统一走全局 `SysOps`，这里只描述搜索目标和条件。
#[derive(Clone, Debug)]
pub struct MemorySearchRequest {
    pub query: String,
    pub search_type: usize,
    pub wildcard: bool,
    pub match_case: bool,
    pub threads: usize,
    pub max_results: usize,
    pub limit_range: Option<(u64, u64)>,
    pub target: MemorySearchTarget,
}

fn parse_pid_list(input: &str) -> Result<Vec<u32>, ValidationError> {
    let mut pids = Vec::new();
    let mut seen = HashSet::new();
    for token in input.split(|ch: char| ch.is_whitespace() || ch == ',' || ch == ';') {
        let token = token.trim();
        if token.is_empty() {
            continue;
        }
        let value = if let Some(hex) = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
        {
            u32::from_str_radix(hex, 16)
        } else {
            token.parse::<u32>()
        }
        .map_err(|_| ValidationError::InvalidField {
            field: "pid_list",
            reason: t!("memory_search_invalid_pid", value = token).to_string(),
        })?;
        if seen.insert(value) {
            pids.push(value);
        }
    }
    Ok(pids)
}

const MAX_PATTERN_TOKENS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PatternToken {
    Byte(u8),
    Any,
    Star,
}

struct RegionRange {
    base: u64,
    size: u64,
    label: String,
}

struct SearchJob {
    pid: u32,
    name: String,
    /// Kernel-range jobs carry fixed regions; process jobs collect regions lazily in workers.
    regions: Option<Vec<RegionRange>>,
}

fn push_text_tokens(
    tokens: &mut Vec<PatternToken>,
    ch: char,
    wildcard: bool,
    case_insensitive: bool,
) {
    if wildcard && ch == '?' {
        tokens.push(PatternToken::Any);
        return;
    }
    if wildcard && ch == '*' {
        tokens.push(PatternToken::Star);
        return;
    }
    let ch = if case_insensitive {
        ch.to_ascii_lowercase()
    } else {
        ch
    };
    let mut buf = [0u8; 4];
    for byte in ch.encode_utf8(&mut buf).as_bytes() {
        tokens.push(PatternToken::Byte(*byte));
    }
}

fn push_utf16_tokens(
    tokens: &mut Vec<PatternToken>,
    ch: char,
    wildcard: bool,
    case_insensitive: bool,
) {
    if wildcard && ch == '?' {
        tokens.push(PatternToken::Any);
        return;
    }
    if wildcard && ch == '*' {
        tokens.push(PatternToken::Star);
        return;
    }
    let ch = if case_insensitive {
        ch.to_ascii_lowercase()
    } else {
        ch
    };
    let mut units = [0u16; 2];
    for unit in ch.encode_utf16(&mut units) {
        let bytes = unit.to_le_bytes();
        tokens.push(PatternToken::Byte(bytes[0]));
        tokens.push(PatternToken::Byte(bytes[1]));
    }
}

fn push_hex_tokens(
    tokens: &mut Vec<PatternToken>,
    token: &str,
    wildcard: bool,
) -> Result<(), ValidationError> {
    let token = token.trim();
    if token.is_empty() {
        return Ok(());
    }
    if token == "*" {
        if wildcard {
            tokens.push(PatternToken::Star);
            return Ok(());
        }
        return Err(ValidationError::InvalidField {
            field: "pattern",
            reason: t!("memory_search_invalid_pattern").to_string(),
        }
        .into());
    }
    if token.chars().all(|ch| ch == '?') {
        if !wildcard {
            return Err(ValidationError::InvalidField {
                field: "pattern",
                reason: t!("memory_search_invalid_pattern").to_string(),
            }
            .into());
        }
        for _ in 0..(token.len() / 2).max(1) {
            tokens.push(PatternToken::Any);
        }
        return Ok(());
    }
    let hex = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
        .unwrap_or(token);
    if hex.len() < 2 || hex.len() % 2 != 0 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(ValidationError::InvalidField {
            field: "pattern",
            reason: t!("memory_search_invalid_pattern").to_string(),
        }
        .into());
    }
    let bytes = hex.as_bytes();
    for pair in bytes.chunks_exact(2) {
        let text = std::str::from_utf8(pair).map_err(|_| ValidationError::InvalidField {
            field: "pattern",
            reason: t!("memory_search_invalid_pattern").to_string(),
        })?;
        let value = u8::from_str_radix(text, 16).map_err(|_| ValidationError::InvalidField {
            field: "pattern",
            reason: t!("memory_search_invalid_pattern").to_string(),
        })?;
        tokens.push(PatternToken::Byte(value));
    }
    Ok(())
}

/// search_type: 0 = UTF-8 文本，1 = 十六进制字节，2 = UTF-16LE 文本。
pub fn build_pattern(
    search_type: usize,
    query: &str,
    wildcard: bool,
    match_case: bool,
) -> Result<Vec<PatternToken>, ValidationError> {
    if query.is_empty() {
        return Err(ValidationError::InvalidField {
            field: "query",
            reason: t!("memory_search_empty_pattern").to_string(),
        });
    }
    let mut tokens = Vec::new();
    let case_insensitive = search_type != 1 && !match_case;
    match search_type {
        0 | 2 => {
            for ch in query.chars() {
                if search_type == 0 {
                    push_text_tokens(&mut tokens, ch, wildcard, case_insensitive);
                } else {
                    push_utf16_tokens(&mut tokens, ch, wildcard, case_insensitive);
                }
            }
        }
        _ => {
            let trimmed = query.trim();
            if wildcard {
                for token in trimmed.split_whitespace() {
                    push_hex_tokens(&mut tokens, token, true)?;
                }
            } else {
                let text = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                    .unwrap_or(trimmed);
                let cleaned: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
                push_hex_tokens(&mut tokens, &cleaned, false)?;
            }
        }
    }
    if tokens.len() > MAX_PATTERN_TOKENS {
        return Err(ValidationError::InvalidField {
            field: "pattern",
            reason: t!("memory_search_invalid_pattern").to_string(),
        }
        .into());
    }
    if tokens
        .iter()
        .all(|token| matches!(token, PatternToken::Star))
    {
        return Err(ValidationError::InvalidField {
            field: "pattern",
            reason: t!("memory_search_invalid_pattern").to_string(),
        }
        .into());
    }
    Ok(tokens)
}

fn min_pattern_len(tokens: &[PatternToken]) -> usize {
    tokens
        .iter()
        .filter(|token| !matches!(token, PatternToken::Star))
        .count()
}

fn is_case_insensitive_byte(value: u8, case_insensitive: bool) -> u8 {
    if case_insensitive {
        value.to_ascii_lowercase()
    } else {
        value
    }
}

fn wildcard_next_match(
    data: &[u8],
    from: usize,
    tokens: &[PatternToken],
    case_insensitive: bool,
    cancelled: &dyn Fn() -> bool,
) -> Option<(usize, usize)> {
    let m = tokens.len();
    if m == 0 || from >= data.len() {
        return None;
    }
    let mut states: Vec<Option<usize>> = vec![None; m + 1];
    let mut next: Vec<Option<usize>> = vec![None; m + 1];
    for pos in from..=data.len() {
        if (pos & 0xFFF) == 0 && cancelled() {
            return None;
        }
        // A new match may begin at this position.
        if pos < data.len() {
            match states[0] {
                Some(start) => states[0] = Some(start.min(pos)),
                None => states[0] = Some(pos),
            }
        }
        // Epsilon closure: '*' may match the empty sequence.
        for index in 0..m {
            if matches!(tokens[index], PatternToken::Star)
                && let Some(start) = states[index]
            {
                match states[index + 1] {
                    Some(existing) => states[index + 1] = Some(existing.min(start)),
                    None => states[index + 1] = Some(start),
                }
            }
        }
        if let Some(start) = states[m]
            && pos > start
        {
            return Some((start, pos));
        }
        if pos == data.len() {
            break;
        }
        next.fill(None);
        let byte = data[pos];
        for index in 0..m {
            let Some(start) = states[index] else {
                continue;
            };
            match tokens[index] {
                PatternToken::Star => match next[index] {
                    Some(existing) => next[index] = Some(existing.min(start)),
                    None => next[index] = Some(start),
                },
                PatternToken::Any => match next[index + 1] {
                    Some(existing) => next[index + 1] = Some(existing.min(start)),
                    None => next[index + 1] = Some(start),
                },
                PatternToken::Byte(expected)
                    if is_case_insensitive_byte(byte, case_insensitive)
                        == is_case_insensitive_byte(expected, case_insensitive) =>
                {
                    match next[index + 1] {
                        Some(existing) => next[index + 1] = Some(existing.min(start)),
                        None => next[index + 1] = Some(start),
                    }
                }
                PatternToken::Byte(_) => {}
            }
        }
        std::mem::swap(&mut states, &mut next);
    }
    None
}

struct CompiledPattern<'a> {
    tokens: &'a [PatternToken],
    fixed: Option<Vec<u8>>,
    fixed_finder: Option<memchr::memmem::Finder<'static>>,
    case_insensitive: bool,
    min_len: usize,
}

impl<'a> CompiledPattern<'a> {
    fn new(tokens: &'a [PatternToken], case_insensitive: bool) -> Self {
        let fixed = if tokens
            .iter()
            .all(|token| matches!(token, PatternToken::Byte(_)))
        {
            Some(
                tokens
                    .iter()
                    .map(|token| match token {
                        PatternToken::Byte(byte) => *byte,
                        _ => 0,
                    })
                    .collect::<Vec<u8>>(),
            )
        } else {
            None
        };
        let fixed_finder = if case_insensitive {
            None
        } else {
            fixed.as_ref().map(|bytes| {
                memchr::memmem::FinderBuilder::new().build_forward_owned(bytes.clone())
            })
        };
        Self {
            tokens,
            fixed,
            fixed_finder,
            case_insensitive,
            min_len: min_pattern_len(tokens),
        }
    }

    fn next_match(
        &self,
        data: &[u8],
        from: usize,
        cancelled: &dyn Fn() -> bool,
    ) -> Option<(usize, usize)> {
        if self.min_len == 0 || from + self.min_len > data.len() || cancelled() {
            return None;
        }
        if let Some(fixed) = &self.fixed {
            let len = fixed.len();
            if len == 0 || from + len > data.len() {
                return None;
            }
            if !self.case_insensitive {
                let finder = self.fixed_finder.as_ref()?;
                let relative = finder.find(&data[from..])?;
                let start = from + relative;
                return Some((start, start + len));
            }
            let first = fixed[0].to_ascii_lowercase();
            let mut index = from;
            while index + len <= data.len() {
                if (index & 0xFFF) == 0 && cancelled() {
                    return None;
                }
                if data[index].to_ascii_lowercase() == first
                    && data[index..index + len]
                        .iter()
                        .zip(fixed.iter())
                        .all(|(left, right)| {
                            left.to_ascii_lowercase() == right.to_ascii_lowercase()
                        })
                {
                    return Some((index, index + len));
                }
                index += 1;
            }
            return None;
        }
        wildcard_next_match(data, from, self.tokens, self.case_insensitive, cancelled)
    }
}

fn readable_protect(protect: u32) -> bool {
    if protect & PAGE_GUARD != 0 || protect & PAGE_NOACCESS != 0 {
        return false;
    }
    matches!(
        protect & 0xFF,
        PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY
    )
}

fn protection_text(protect: u32) -> &'static str {
    match protect & 0xFF {
        PAGE_EXECUTE => "--X",
        PAGE_EXECUTE_READ => "R-X",
        PAGE_EXECUTE_READWRITE => "RWX",
        PAGE_EXECUTE_WRITECOPY => "RWX",
        PAGE_READONLY => "R--",
        PAGE_READWRITE => "RW-",
        PAGE_WRITECOPY => "RW-",
        _ => "---",
    }
}

fn type_text(kind: u32) -> &'static str {
    if kind == MEM_IMAGE {
        "MEM_IMAGE"
    } else if kind == MEM_MAPPED {
        "MEM_MAPPED"
    } else if kind == MEM_PRIVATE {
        "MEM_PRIVATE"
    } else {
        "MEM_UNKNOWN"
    }
}

fn mapped_path(handle: HANDLE, address: u64, dos_map: &[(String, String)]) -> String {
    let mut buffer = vec![0u16; 1024];
    let len = unsafe {
        GetMappedFileNameW(
            handle,
            address as *const c_void,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    };
    if len == 0 {
        String::new()
    } else {
        let nt_path = String::from_utf16_lossy(&buffer[..len as usize]);
        crate::windows::process::process_details::nt_to_dos_path(&nt_path, dos_map)
    }
}

fn read_target(handle: HANDLE, address: u64, length: usize) -> Option<Vec<u8>> {
    let mut buffer = vec![0u8; length];
    let mut read = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            handle,
            address as *const c_void,
            buffer.as_mut_ptr() as *mut c_void,
            length,
            &mut read,
        )
    };
    if ok == 0 || read == 0 {
        return None;
    }
    buffer.truncate(read);
    Some(buffer)
}

fn pe_section_name(handle: HANDLE, module_base: u64, address: u64) -> String {
    if address < module_base {
        return String::new();
    }
    let Some(dos) = read_target(handle, module_base, 0x40) else {
        return String::new();
    };
    let Some(pe_offset) = crate::windows::system::pe_layout::pe_offset(&dos) else {
        return String::new();
    };
    if pe_offset == 0 {
        return String::new();
    }
    let Some(header) = read_target(handle, module_base + u64::from(pe_offset), 0x18) else {
        return String::new();
    };
    let Some(header) = crate::windows::system::pe_layout::parse_pe_header(&header) else {
        return String::new();
    };
    let section_count = header.section_count as usize;
    if section_count == 0 || section_count > 256 {
        return String::new();
    }
    let table_offset = module_base + u64::from(pe_offset) + 24 + u64::from(header.optional_size);
    let Some(table) = read_target(handle, table_offset, section_count * 40) else {
        return String::new();
    };
    let rva = address - module_base;
    for section in crate::windows::system::pe_layout::parse_sections(&table, section_count) {
        let start = u64::from(section.virtual_address);
        if rva >= start && rva < start.saturating_add(section.span()) {
            return section.name;
        }
    }
    String::new()
}

fn collect_region_tasks(
    pid: u32,
    limit: Option<(u64, u64)>,
    dos_map: &[(String, String)],
) -> Vec<RegionRange> {
    let raw = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
    let Ok(handle) = Handle::new(raw) else {
        return Vec::new();
    };
    let mut tasks = Vec::new();
    let mut address = limit.map(|(start, _)| start & !0xFFF).unwrap_or(0);
    let limit_end = limit.map(|(_, end)| end.saturating_add(1));
    let page = 0x1000u64;
    loop {
        if address >= 0x7FFF_FFFF_0000 {
            break;
        }
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let written = unsafe {
            VirtualQueryEx(
                handle.0,
                address as *const c_void,
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            break;
        }
        let region_base = mbi.BaseAddress as usize as u64;
        let region_size = mbi.RegionSize as u64;
        if region_size == 0 {
            break;
        }
        let region_end = region_base.saturating_add(region_size);
        let mut base = region_base;
        let mut end = region_end;
        if let Some((limit_start, limit_end)) = limit {
            if limit_start >= end || limit_end < base {
                address = region_end;
                continue;
            }
            base = base.max(limit_start);
            end = end.min(limit_end);
        }
        if mbi.State == MEM_COMMIT && readable_protect(mbi.Protect) && end > base {
            let label = {
                let prot = protection_text(mbi.Protect);
                let kind = type_text(mbi.Type);
                let path = if mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED {
                    mapped_path(handle.0, region_base, dos_map)
                } else {
                    String::new()
                };
                if mbi.Type == MEM_IMAGE && !path.is_empty() {
                    let basename = std::path::Path::new(&path)
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.clone());
                    let module_base = mbi.AllocationBase as usize as u64;
                    let section = pe_section_name(handle.0, module_base, region_base);
                    if section.is_empty() {
                        basename
                    } else {
                        format!("{basename} [{section}]")
                    }
                } else if !path.is_empty() {
                    std::path::Path::new(&path)
                        .file_name()
                        .map(|name| name.to_string_lossy().into_owned())
                        .unwrap_or(path)
                } else {
                    format!("{prot} {kind}")
                }
            };
            tasks.push(RegionRange {
                base,
                size: end - base,
                label,
            });
        }
        let next = region_end.max(address.saturating_add(page));
        if next <= address || limit_end.is_some_and(|end| next >= end) {
            break;
        }
        address = next;
    }
    tasks
}

fn nearby_text(data: &[u8], match_start: usize, match_end: usize) -> String {
    let start = match_start.saturating_sub(16);
    let end = (match_end + 24).min(data.len());
    let mut out = String::new();
    for byte in &data[start..end] {
        let ch = *byte;
        if (0x20..0x7F).contains(&ch) {
            out.push(ch as char);
        } else if ch == b'\t' || ch == b'\r' || ch == b'\n' {
            out.push(' ');
        } else {
            out.push('.');
        }
    }
    out.chars().take(96).collect()
}

fn record_fatal_error(fatal_error: &Mutex<Option<AppError>>, stop: &AtomicBool, error: AppError) {
    let mut slot = fatal_error
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if slot.is_none() {
        *slot = Some(error);
    }
    stop.store(true, Ordering::Relaxed);
}

fn search_job_regions(
    memory: &dyn MemoryView,
    job: &SearchJob,
    regions: &[RegionRange],
    compiled: &CompiledPattern<'_>,
    results: &Mutex<Vec<Vec<String>>>,
    stop: &AtomicBool,
    cancel: Option<&crate::services::background::CancelToken>,
    max_results: usize,
    read_failures: &Mutex<HashMap<u32, String>>,
) -> Result<(), KernelError> {
    let chunk_size = 256 * 1024usize;
    let overlap = if compiled.fixed.is_some() {
        compiled.min_len.saturating_sub(1).min(chunk_size / 2)
    } else {
        64
    };
    let step = chunk_size.saturating_sub(overlap).max(1);
    let mut buffer = vec![0u8; chunk_size];
    for region in regions {
        let mut offset = 0u64;
        let mut seen = HashSet::new();
        while offset < region.size {
            if stop.load(Ordering::Relaxed) || cancel.is_some_and(|token| token.is_cancelled()) {
                return Ok(());
            }
            let length = ((region.size - offset) as usize).min(chunk_size);
            let slice = &mut buffer[..length];
            let read = match memory.read(region.base.saturating_add(offset), slice) {
                Ok(read) if read > 0 => read.min(length),
                Ok(_) => {
                    offset = offset.saturating_add(step as u64);
                    continue;
                }
                Err(error) => {
                    if matches!(error, KernelError::DriverClosing) {
                        return Err(error);
                    }
                    // 内核地址空间读取失败直接报错；进程区域失败则跳过继续搜索。
                    if job.pid == 0 {
                        return Err(error);
                    }
                    let mut failures = read_failures
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    failures.entry(job.pid).or_insert(error.to_string());
                    offset = offset.saturating_add(step as u64);
                    continue;
                }
            };
            let data = &buffer[..read];
            let mut from = 0usize;
            let mut rows = Vec::new();
            let cancelled =
                || stop.load(Ordering::Relaxed) || cancel.is_some_and(|token| token.is_cancelled());
            while let Some((start, end)) = compiled.next_match(data, from, &cancelled) {
                if cancelled() {
                    return Ok(());
                }
                let address = region.base + offset + start as u64;
                if compiled.fixed.is_none() && !seen.insert(address) {
                    from = start + 1;
                    continue;
                }
                let nearby = nearby_text(data, start, end);
                rows.push(vec![
                    job.name.clone(),
                    job.pid.to_string(),
                    format!("0x{address:X}"),
                    nearby,
                    region.label.clone(),
                ]);
                if rows.len() >= max_results {
                    break;
                }
                from = start + 1;
            }
            if cancelled() {
                return Ok(());
            }
            if !rows.is_empty() {
                let mut guard = results.lock().unwrap_or_else(|error| error.into_inner());
                guard.extend(rows);
                if guard.len() >= max_results {
                    guard.truncate(max_results);
                    stop.store(true, Ordering::Relaxed);
                    return Ok(());
                }
            }
            offset = offset.saturating_add(step as u64);
        }
    }
    Ok(())
}

fn search_job(
    job: &SearchJob,
    regions: &[RegionRange],
    compiled: &CompiledPattern<'_>,
    results: &Mutex<Vec<Vec<String>>>,
    stop: &AtomicBool,
    cancel: Option<&crate::services::background::CancelToken>,
    max_results: usize,
    fatal_error: &Mutex<Option<AppError>>,
    read_failures: &Mutex<HashMap<u32, String>>,
) {
    let outcome = with_memory(job.pid, MemAccess::Read, |memory| {
        search_job_regions(
            memory,
            job,
            regions,
            compiled,
            results,
            stop,
            cancel,
            max_results,
            read_failures,
        )
    });
    if let Err(error) = outcome {
        if job.pid == 0 || matches!(error, KernelError::DriverClosing) {
            record_fatal_error(fatal_error, stop, AppError::from(error));
        } else {
            let mut failures = read_failures
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            failures.entry(job.pid).or_insert(error.to_string());
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MemorySearchOutcome {
    pub rows: Vec<Vec<String>>,
    /// The scan stopped because `max_results` was reached.
    pub truncated: bool,
    /// The caller cancelled the scan.
    pub cancelled: bool,
}

#[cfg(test)]
pub fn search_memory(request: MemorySearchRequest) -> Result<Vec<Vec<String>>, AppError> {
    search_memory_inner(request, None).map(|outcome| outcome.rows)
}

/// 可由后台任务中心取消的搜索入口：提交 replace 任务时旧搜索会收到取消信号。
pub fn search_memory_cancellable(
    request: MemorySearchRequest,
    cancel: &crate::services::background::CancelToken,
) -> Result<Vec<Vec<String>>, AppError> {
    search_memory_inner(request, Some(cancel)).map(|outcome| outcome.rows)
}

/// MCP/headless 入口：保留结束原因，区分结果上限截断与主动取消。
pub fn search_memory_cancellable_outcome(
    request: MemorySearchRequest,
    cancel: &crate::services::background::CancelToken,
) -> Result<MemorySearchOutcome, AppError> {
    search_memory_inner(request, Some(cancel))
}

fn search_memory_inner(
    request: MemorySearchRequest,
    cancel: Option<&crate::services::background::CancelToken>,
) -> Result<MemorySearchOutcome, AppError> {
    let case_insensitive = request.search_type != 1 && !request.match_case;
    let tokens = build_pattern(
        request.search_type,
        &request.query,
        request.wildcard,
        request.match_case,
    )?;
    let compiled = CompiledPattern::new(&tokens, case_insensitive);
    if compiled.min_len == 0 {
        return Err(ValidationError::InvalidField {
            field: "pattern",
            reason: t!("memory_search_invalid_pattern").to_string(),
        }
        .into());
    }
    let max_results = request.max_results.max(1);
    let limit_range = request.limit_range;
    let dos_map = if matches!(&request.target, MemorySearchTarget::Processes { .. }) {
        crate::windows::process::process_details::dos_device_map()
    } else {
        std::sync::Arc::new(Vec::new())
    };
    let mut jobs: Vec<SearchJob> = Vec::new();
    match request.target {
        MemorySearchTarget::Processes {
            all_processes,
            pid_list,
        } => {
            let pids = if all_processes {
                Vec::new()
            } else {
                parse_pid_list(&pid_list)?
            };
            if !all_processes && pids.is_empty() {
                return Err(ValidationError::InvalidField {
                    field: "pid_list",
                    reason: t!("memory_search_no_process").to_string(),
                }
                .into());
            }
            let snapshot =
                crate::windows::process::process::snapshot_processes().map_err(|error| {
                    BackendError::Io {
                        operation: "snapshot processes",
                        source: error,
                    }
                })?;
            let names: HashMap<u32, String> = snapshot
                .into_iter()
                .map(|(pid, _, name)| (pid, name))
                .collect();
            let target_pids: Vec<(u32, String)> = if all_processes {
                let mut pids: Vec<(u32, String)> = names
                    .iter()
                    .filter(|(pid, _)| **pid != 0)
                    .map(|(pid, name)| (*pid, name.clone()))
                    .collect();
                pids.sort_by_key(|(pid, _)| *pid);
                pids
            } else {
                pids.iter()
                    .map(|pid| {
                        (
                            *pid,
                            names
                                .get(pid)
                                .cloned()
                                .unwrap_or_else(|| format!("PID {pid}")),
                        )
                    })
                    .collect()
            };
            if target_pids.is_empty() {
                return Err(ValidationError::InvalidField {
                    field: "pid_list",
                    reason: t!("memory_search_no_process").to_string(),
                }
                .into());
            }
            for (pid, name) in target_pids {
                jobs.push(SearchJob {
                    pid,
                    name,
                    regions: None,
                });
            }
        }
        MemorySearchTarget::KernelRange { start, end } => {
            let start = crate::domain::common::parse_hex_u64(&start).ok_or_else(|| {
                ValidationError::InvalidField {
                    field: "range",
                    reason: t!("memory_search_invalid_range").to_string(),
                }
            })?;
            let end = crate::domain::common::parse_hex_u64(&end).ok_or_else(|| {
                ValidationError::InvalidField {
                    field: "range",
                    reason: t!("memory_search_invalid_range").to_string(),
                }
            })?;
            if end < start {
                return Err(ValidationError::InvalidField {
                    field: "range",
                    reason: t!("memory_search_invalid_range").to_string(),
                }
                .into());
            }
            jobs.push(SearchJob {
                pid: 0,
                name: "Kernel".into(),
                regions: Some(vec![RegionRange {
                    base: start,
                    size: end.saturating_sub(start).saturating_add(1),
                    label: "Kernel".into(),
                }]),
            });
        }
    }
    if jobs.is_empty() {
        return Ok(MemorySearchOutcome::default());
    }
    let worker_count =
        crate::services::background::parallel_worker_limit(request.threads, jobs.len());
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let results = Mutex::new(Vec::new());
    let fatal_error = Mutex::new(None);
    let read_failures = Mutex::new(HashMap::<u32, String>::new());
    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            scope.spawn(|| {
                let _permit = crate::services::background::acquire_work_permit();
                loop {
                    if stop.load(Ordering::Relaxed)
                        || cancel.is_some_and(|token| token.is_cancelled())
                    {
                        break;
                    }
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = jobs.get(index) else {
                        break;
                    };
                    if let Some(regions) = job.regions.as_deref() {
                        search_job(
                            job,
                            regions,
                            &compiled,
                            &results,
                            &stop,
                            cancel,
                            max_results,
                            &fatal_error,
                            &read_failures,
                        );
                    } else {
                        let regions = collect_region_tasks(job.pid, limit_range, &dos_map);
                        if !regions.is_empty() {
                            search_job(
                                job,
                                &regions,
                                &compiled,
                                &results,
                                &stop,
                                cancel,
                                max_results,
                                &fatal_error,
                                &read_failures,
                            );
                        }
                    }
                }
            });
        }
    });
    if let Some(error) = fatal_error
        .into_inner()
        .unwrap_or_else(|error| error.into_inner())
    {
        return Err(error);
    }
    let failures: Vec<(u32, String)> = read_failures
        .into_inner()
        .unwrap_or_else(|error| error.into_inner())
        .into_iter()
        .collect();
    for (_pid, error) in failures {
        log::warn!("读取进程内存失败：{error}；该进程的内存区域将被跳过");
    }
    let rows = results
        .into_inner()
        .unwrap_or_else(|error| error.into_inner());
    // 多线程搜索的完成顺序不固定；先一次性解析数值排序键，再按 PID 与地址排序。
    let mut keyed: Vec<(u32, u64, String, Vec<String>)> = rows
        .into_iter()
        .map(|row| {
            let pid = row
                .get(1)
                .and_then(|value| value.trim().parse::<u32>().ok())
                .unwrap_or(0);
            let address = row
                .get(2)
                .and_then(|value| {
                    u64::from_str_radix(
                        value
                            .trim()
                            .trim_start_matches("0x")
                            .trim_start_matches("0X"),
                        16,
                    )
                    .ok()
                })
                .unwrap_or(0);
            let name = row.first().cloned().unwrap_or_default();
            (pid, address, name, row)
        })
        .collect();
    keyed.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
            .then_with(|| a.3.cmp(&b.3))
    });
    let rows: Vec<Vec<String>> = keyed.into_iter().map(|(_, _, _, row)| row).collect();
    let cancelled = cancel.is_some_and(|token| token.is_cancelled());
    let result_limit_hit = stop.load(Ordering::Relaxed);
    let truncated = result_limit_hit && !cancelled && rows.len() >= max_results;
    Ok(MemorySearchOutcome {
        rows,
        truncated,
        cancelled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matcher_handles_stars_question_marks_and_backtracking() {
        let tokens = build_pattern(0, "a*b?c", true, false).unwrap();
        let compiled = CompiledPattern::new(&tokens, true);
        assert_eq!(
            compiled.next_match(b"xxabbbczz", 0, &|| false),
            Some((2, 7))
        );
        assert_eq!(compiled.next_match(b"zzzzzz", 0, &|| false), None);
        let repeated = build_pattern(0, "*A*A*A*B", true, false).unwrap();
        let compiled = CompiledPattern::new(&repeated, true);
        let data = vec![b'a'; 64 * 1024];
        assert_eq!(compiled.next_match(&data, 0, &|| false), None);
    }

    #[test]
    fn builds_text_and_hex_patterns() {
        let tokens = build_pattern(0, "Ab?*", true, false).unwrap();
        assert_eq!(tokens[0], PatternToken::Byte(b'a'));
        assert_eq!(tokens[1], PatternToken::Byte(b'b'));
        assert_eq!(tokens[2], PatternToken::Any);
        assert_eq!(tokens[3], PatternToken::Star);
        let hex = build_pattern(1, "48 8B ??", true, false).unwrap();
        assert_eq!(hex.len(), 3);
        assert_eq!(hex[2], PatternToken::Any);
    }

    #[test]
    fn searches_current_process_memory() {
        // 使用独立的大块分配，避免自搜索命中查询模式本身的小堆副本。
        let probe = b"OpenSysView_MEMSEARCH_PROBE_7F3A9C";
        let mut marker = vec![0u8; 1024 * 1024];
        marker[..probe.len()].copy_from_slice(probe);
        let pid = std::process::id();
        let address = marker.as_ptr() as u64;
        let start = address & !0xFFF;
        let end = address + marker.len() as u64 + 0xFFF;
        let request = MemorySearchRequest {
            query: "4F 70 65 6E 53 79 73 56 69 65 77 5F 4D 45 4D 53 45 41 52 43 48 5F 50 52 4F 42 45 5F 37 46 33 41 39 43".into(),
            search_type: 1,
            wildcard: false,
            match_case: false,
            threads: 2,
            max_results: 64,
            limit_range: Some((start, end)),
            target: MemorySearchTarget::Processes {
                all_processes: false,
                pid_list: pid.to_string(),
            },
        };
        let rows = search_memory(request).unwrap();
        let expected = format!("0x{address:X}");
        assert!(
            rows.iter().any(|row| row.get(2) == Some(&expected)),
            "expected match at {expected}, got {rows:?}"
        );
        drop(marker);
    }

    #[test]
    fn wildcard_matcher_cancels_inside_scan_and_rejects_oversized_pattern() {
        let tokens = build_pattern(0, "a*b", true, false).expect("pattern");
        let compiled = CompiledPattern::new(&tokens, false);
        let data = vec![b'x'; 64 * 1024];
        assert_eq!(compiled.next_match(&data, 0, &|| true), None);
        let long = "a".repeat(MAX_PATTERN_TOKENS + 1);
        assert!(build_pattern(0, &long, true, false).is_err());
    }

    #[test]
    fn outcome_reports_result_limit_separately_from_cancel() {
        let marker = b"OPENSYSVIEW_MEMSEARCH_LIMIT_PROBE";
        let mut buffer = vec![0u8; 1024 * 1024];
        for index in 0..8 {
            let offset = index * 256;
            buffer[offset..offset + marker.len()].copy_from_slice(marker);
        }
        let pid = std::process::id();
        let start = (buffer.as_ptr() as u64) & !0xFFF;
        let end = buffer.as_ptr() as u64 + buffer.len() as u64 + 0xFFF;
        let request = |max_results: usize| {
            MemorySearchRequest {
            query: "4F 50 45 4E 53 59 53 56 49 45 57 5F 4D 45 4D 53 45 41 52 43 48 5F 4C 49 4D 49 54 5F 50 52 4F 42 45".into(),
            search_type: 1,
            wildcard: false,
            match_case: false,
            threads: 2,
            max_results,
            limit_range: Some((start, end)),
            target: MemorySearchTarget::Processes {
                all_processes: false,
                pid_list: pid.to_string(),
            },
        }
        };
        let cancel = crate::services::background::CancelToken::new();
        let limited = search_memory_cancellable_outcome(request(1), &cancel).unwrap();
        assert_eq!(limited.rows.len(), 1);
        assert!(
            limited.truncated,
            "hitting max_results should report truncated"
        );
        assert!(!limited.cancelled);

        let full = search_memory_cancellable_outcome(request(100), &cancel).unwrap();
        assert!(full.rows.len() >= 8);
        assert!(!full.truncated);
        assert!(!full.cancelled);
        drop(buffer);
    }
}
