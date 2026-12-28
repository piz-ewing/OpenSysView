use super::*;

pub(crate) fn protect_name(protect: u32) -> String {
    if protect == 0 {
        return "-".into();
    }
    let mut suffix = String::new();
    if protect & PAGE_GUARD != 0 {
        suffix.push_str("+G");
    }
    if protect & PAGE_NOCACHE != 0 {
        suffix.push_str("+N");
    }
    if protect & PAGE_WRITECOMBINE != 0 {
        suffix.push_str("+WC");
    }
    let base = match protect & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE) {
        PAGE_NOACCESS => "---",
        PAGE_READONLY => "R--",
        PAGE_READWRITE => "RW-",
        PAGE_WRITECOPY => "RWC",
        PAGE_EXECUTE => "--X",
        PAGE_EXECUTE_READ => "R-X",
        PAGE_EXECUTE_READWRITE => "RWX",
        PAGE_EXECUTE_WRITECOPY => "RWXC",
        0 => "-",
        _ => "---",
    };
    if suffix.is_empty() {
        base.to_owned()
    } else {
        format!("{base}{suffix}")
    }
}

pub(crate) fn state_name(state: u32) -> &'static str {
    match state {
        MEM_COMMIT => "MEM_COMMIT",
        MEM_RESERVE => "MEM_RESERVE",
        MEM_FREE => "MEM_FREE",
        _ => "-",
    }
}

pub(crate) fn type_name(kind: u32) -> &'static str {
    match kind {
        MEM_IMAGE => "MEM_IMAGE",
        MEM_MAPPED => "MEM_MAPPED",
        MEM_PRIVATE => "MEM_PRIVATE",
        _ => "-",
    }
}

pub(crate) fn dos_device_map() -> std::sync::Arc<Vec<(String, String)>> {
    crate::windows::kernel::system_cache::dos_device_map()
}

pub(crate) fn nt_to_dos_path(path: &str, map: &[(String, String)]) -> String {
    for (device, drive) in map {
        if let Some(rest) = path.strip_prefix(device.as_str()) {
            return format!("{drive}{rest}");
        }
    }
    path.to_owned()
}

pub(crate) fn pe_sections(path: &str) -> Vec<(String, u64, u64)> {
    let mut sections = Vec::new();
    let Ok(mut file) = fs::File::open(path) else {
        return sections;
    };
    let mut dos = [0u8; 64];
    if file.read_exact(&mut dos).is_err() {
        return sections;
    }
    let Some(pe_offset) = crate::windows::system::pe_layout::pe_offset(&dos) else {
        return sections;
    };
    if file.seek(SeekFrom::Start(u64::from(pe_offset))).is_err() {
        return sections;
    }
    let mut header = [0u8; 24];
    if file.read_exact(&mut header).is_err() {
        return sections;
    }
    let Some(header) = crate::windows::system::pe_layout::parse_pe_header(&header) else {
        return sections;
    };
    let count = header.section_count as usize;
    if file
        .seek(SeekFrom::Start(
            u64::from(pe_offset) + 24 + u64::from(header.optional_size),
        ))
        .is_err()
    {
        return sections;
    }
    let count = count.min(256);
    let mut raw = vec![0u8; count * 40];
    if file.read_exact(&mut raw).is_err() {
        return sections;
    }
    for section in crate::windows::system::pe_layout::parse_sections(&raw, count) {
        let size = section.span();
        if !section.name.is_empty() && size > 0 {
            sections.push((section.name, u64::from(section.virtual_address), size));
        }
    }
    sections
}

pub(crate) fn thread_stacks(pid: u32, process: &Handle) -> Vec<(u64, u64, u32)> {
    let mut stacks = Vec::new();
    for tid in query_process_threads(pid).keys().copied() {
        let Ok(thread) = Handle::new(unsafe {
            OpenThread(
                THREAD_QUERY_LIMITED_INFORMATION | THREAD_QUERY_INFORMATION,
                0,
                tid,
            )
        }) else {
            continue;
        };
        let Some(basic) = (unsafe { query_thread_basic(thread.0) }) else {
            continue;
        };
        let teb = basic.teb_base_address;
        if teb == 0 {
            continue;
        }
        let stack_base = read_mem::<usize>(process.0, teb + 0x8).unwrap_or(0) as u64;
        let stack_limit = read_mem::<usize>(process.0, teb + 0x10).unwrap_or(0) as u64;
        if stack_base > stack_limit && stack_limit != 0 {
            stacks.push((stack_limit, stack_base, tid));
        }
    }
    stacks
}

pub(crate) fn image_area_label(
    base: usize,
    modules: &[ModuleInfo],
    section_cache: &mut HashMap<usize, Vec<(String, u64, u64)>>,
) -> String {
    let base64 = base as u64;
    let Some(module) = modules
        .iter()
        .filter(|module| {
            module.base != 0
                && base64 >= module.base
                && base64 < module.base.saturating_add(module.size)
        })
        .max_by_key(|module| module.base)
    else {
        return "Image".into();
    };
    let file_name = module
        .path
        .rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(&module.name)
        .to_owned();
    if base64 == module.base {
        return format!("{file_name} [Headers]");
    }
    let key = module.base as usize;
    let sections = section_cache
        .entry(key)
        .or_insert_with(|| pe_sections(&module.path));
    for (name, rva, size) in sections.iter() {
        let start = module.base.saturating_add(*rva);
        let end = start.saturating_add(*size);
        if base64 >= start && base64 < end {
            return format!("{file_name} [{name}]");
        }
    }
    "Image".into()
}

#[cfg(test)]
pub(crate) fn query_memory(pid: u32) -> (DetailTable, Vec<MemoryInfo>) {
    query_memory_inner(pid, None)
}

pub(crate) fn query_memory_cancellable(
    pid: u32,
    cancel: &crate::services::background::CancelToken,
) -> (DetailTable, Vec<MemoryInfo>) {
    query_memory_inner(pid, Some(cancel))
}

pub(crate) fn query_memory_inner(
    pid: u32,
    cancel: Option<&crate::services::background::CancelToken>,
) -> (DetailTable, Vec<MemoryInfo>) {
    let cancelled = || cancel.is_some_and(|token| token.is_cancelled());
    let mut table = memory_table();
    let mut records = Vec::new();
    let handle = match open_process_result(pid, true) {
        Ok(handle) => handle,
        Err(error) => {
            log::warn!("无法读取进程内存：{error}；内存列表将显示为空");
            return (table, records);
        }
    };
    let device_map = dos_device_map();
    let modules = collect_modules(pid);
    let peb = unsafe { query_process_basic(handle.0) }
        .map(|info| info.peb_base_address)
        .unwrap_or(0);
    let process_heap = if peb != 0 {
        read_mem::<usize>(handle.0, peb + 0x30).unwrap_or(0) as u64
    } else {
        0
    };
    let stacks = thread_stacks(pid, &handle);
    let mut mapped_cache: HashMap<usize, String> = HashMap::new();
    let mut section_cache: HashMap<usize, Vec<(String, u64, u64)>> = HashMap::new();
    let mut address = 0usize;
    for _ in 0..100_000 {
        if cancelled() {
            break;
        }
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let written = unsafe {
            VirtualQueryEx(
                handle.0,
                address as *const c_void,
                &mut mbi,
                size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if written == 0 {
            break;
        }
        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        if size == 0 {
            break;
        }
        let module = if mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED {
            let alloc = mbi.AllocationBase as usize;
            if let Some(cached) = mapped_cache.get(&alloc) {
                cached.clone()
            } else {
                let mut buffer = vec![0u16; 1024];
                let len = unsafe {
                    GetMappedFileNameW(
                        handle.0,
                        base as *const c_void,
                        buffer.as_mut_ptr(),
                        buffer.len() as u32,
                    )
                };
                let path = if len > 0 {
                    nt_to_dos_path(
                        &String::from_utf16_lossy(&buffer[..len as usize]),
                        &device_map,
                    )
                } else {
                    String::new()
                };
                mapped_cache.insert(alloc, path.clone());
                path
            }
        } else {
            String::new()
        };
        let base64 = base as u64;
        let alloc_base = mbi.AllocationBase as usize as u64;
        let area = if mbi.State == MEM_FREE {
            "已释放".into()
        } else if mbi.State != MEM_COMMIT {
            String::new()
        } else if mbi.Type == MEM_IMAGE {
            image_area_label(base, &modules, &mut section_cache)
        } else if mbi.Type == MEM_MAPPED {
            "Mapped Memory".into()
        } else if let Some((_, _, tid)) = stacks
            .iter()
            .find(|(limit, end, _)| base64 >= *limit && base64 < *end)
        {
            format!("Stack (TID {tid})")
        } else if process_heap != 0 && alloc_base == process_heap {
            "Heap (Default)".into()
        } else if mbi.Type == MEM_PRIVATE {
            "Private Memory".into()
        } else {
            String::new()
        };
        let protect = protect_name(mbi.Protect);
        let state = state_name(mbi.State).to_owned();
        let kind = type_name(mbi.Type).to_owned();
        let record = MemoryInfo {
            address: base64,
            size: size as u64,
            base: alloc_base,
            protect: mbi.Protect,
            state,
            kind,
            area,
            module,
        };
        let row_class = crate::domain::process_details::is_private_executable(&record)
            .then_some("row-private-exec");
        table.row_keys.push(records.len().to_string());
        table.push_row(
            0,
            vec![
                format!("0x{base:X}"),
                format!("0x{size:X}"),
                protect,
                record.state.clone(),
                record.kind.clone(),
                format!("0x{alloc_base:X}"),
                record.area.clone(),
                record.module.clone(),
            ],
            row_class,
        );
        records.push(record);
        address = base.saturating_add(size);
        if address == 0 {
            break;
        }
    }
    (table, records)
}

pub(crate) fn collect_base_relocations(pe: &goblin::pe::PE<'_>) -> Vec<(u32, u8)> {
    let mut relocations = Vec::new();
    let Some(data) = &pe.relocation_data else {
        return relocations;
    };
    for block in data.blocks() {
        let Ok(block) = block else {
            break;
        };
        for word in block.words() {
            let Ok(word) = word else {
                break;
            };
            let kind = word.reloc_type();
            if kind == 3 || kind == 10 {
                relocations.push((block.rva.wrapping_add(word.offset() as u32), kind));
            }
        }
    }
    relocations
}

pub(crate) fn collect_iat_ranges(pe: &goblin::pe::PE<'_>) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    if let Some(directory) = pe
        .header
        .optional_header
        .as_ref()
        .and_then(|header| header.data_directories.get_import_address_table())
        && directory.virtual_address != 0
        && directory.size != 0
    {
        ranges.push((directory.virtual_address, directory.size));
    }
    let pointer_size = if pe.is_64 { 8u32 } else { 4u32 };
    if let Some(import_data) = &pe.import_data {
        for entry in &import_data.import_data {
            let iat_rva = entry.import_directory_entry.import_address_table_rva;
            if iat_rva == 0 {
                continue;
            }
            let count = entry
                .import_lookup_table
                .as_ref()
                .map(|table| table.len())
                .unwrap_or(entry.import_address_table.len()) as u32;
            if count == 0 {
                continue;
            }
            let size = count.saturating_mul(pointer_size);
            if !ranges
                .iter()
                .any(|(rva, existing)| *rva == iat_rva && *existing >= size)
            {
                ranges.push((iat_rva, size));
            }
        }
    }
    ranges
}

pub(crate) fn expected_section_bytes(
    file: &[u8],
    section: &goblin::pe::section_table::SectionTable,
    relocations: &[(u32, u8)],
    loaded_base: u64,
    image_base: u64,
) -> Option<Vec<u8>> {
    let raw_size = section.size_of_raw_data as usize;
    let virtual_size = section.virtual_size as usize;
    let compare_len = if virtual_size == 0 {
        raw_size
    } else {
        virtual_size.min(raw_size)
    };
    if compare_len == 0 {
        return None;
    }
    let start = section.pointer_to_raw_data as usize;
    if start >= file.len() {
        return None;
    }
    let available = compare_len.min(file.len() - start);
    if available == 0 {
        return None;
    }
    let mut expected = file[start..start + available].to_vec();
    let delta = loaded_base.wrapping_sub(image_base);
    if delta != 0 && !relocations.is_empty() {
        let section_rva = section.virtual_address;
        let section_end = section_rva as u64 + available as u64;
        for &(rva, kind) in relocations {
            let rva64 = rva as u64;
            if rva64 < section_rva as u64 || rva64 >= section_end {
                continue;
            }
            let offset = (rva64 - section_rva as u64) as usize;
            match kind {
                3 => {
                    if offset + 4 <= expected.len() {
                        let value =
                            u32::from_le_bytes(expected[offset..offset + 4].try_into().ok()?)
                                .wrapping_add(delta as u32);
                        expected[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
                    }
                }
                10 => {
                    if offset + 8 <= expected.len() {
                        let value =
                            u64::from_le_bytes(expected[offset..offset + 8].try_into().ok()?)
                                .wrapping_add(delta);
                        expected[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
                    }
                }
                _ => {}
            }
        }
    }
    Some(expected)
}

pub(crate) fn rva_in_iat_ranges(rva: u64, iat_ranges: &[(u32, u32)]) -> bool {
    iat_ranges.iter().any(|(iat_rva, iat_size)| {
        let start = *iat_rva as u64;
        rva >= start && rva < start.saturating_add(*iat_size as u64)
    })
}

pub(crate) fn section_non_iat_len(
    section_rva: u64,
    compare_len: usize,
    iat_ranges: &[(u32, u32)],
) -> u64 {
    let start = section_rva;
    let end = start.saturating_add(compare_len as u64);
    let mut iat_bytes = 0u64;
    for &(iat_rva, iat_size) in iat_ranges {
        let range_start = (iat_rva as u64).max(start);
        let range_end = (iat_rva as u64).saturating_add(iat_size as u64).min(end);
        if range_end > range_start {
            iat_bytes = iat_bytes.saturating_add(range_end - range_start);
        }
    }
    (compare_len as u64).saturating_sub(iat_bytes)
}

/// 读取目标区段并与磁盘预期字节比较。若差异超过区段一半（且区段足够大），
/// 说明该区段在运行时被整体解包/解密（加壳或自修改），逐字节报告为 Inline-Hook
/// 没有意义，返回差异统计让调用方跳过整个区段。
pub(crate) fn detect_runtime_modified_section(
    handle: HANDLE,
    section_address: u64,
    expected: &[u8],
    section_rva: u64,
    iat_ranges: &[(u32, u32)],
) -> Option<(u64, u64)> {
    const MIN_SECTION_BYTES: u64 = 4096;
    let compare_len = expected.len();
    let compared_total = section_non_iat_len(section_rva, compare_len, iat_ranges);
    let mut differing = 0u64;
    let mut offset = 0usize;
    while offset < compare_len {
        let chunk_len = (compare_len - offset).min(64 * 1024);
        let mut actual = vec![0u8; chunk_len];
        let mut read = 0usize;
        let ok = unsafe {
            ReadProcessMemory(
                handle,
                section_address.wrapping_add(offset as u64) as *const c_void,
                actual.as_mut_ptr().cast(),
                chunk_len,
                &mut read,
            )
        };
        if ok != 0 && read > 0 {
            let read = read.min(chunk_len);
            if expected[offset..offset + read] != actual[..read] {
                for index in 0..read {
                    let position = offset + index;
                    let rva = section_rva + position as u64;
                    if rva_in_iat_ranges(rva, iat_ranges) {
                        continue;
                    }
                    if expected[position] != actual[index] {
                        differing += 1;
                        if compared_total >= MIN_SECTION_BYTES && differing * 2 > compared_total {
                            return Some((compared_total, differing));
                        }
                    }
                }
            }
        }
        offset += chunk_len;
    }
    (compared_total >= MIN_SECTION_BYTES && differing * 2 > compared_total)
        .then_some((compared_total, differing))
}

/// 对比目标进程模块的可执行区段与磁盘 PE 文件，列出被修改的字节。
/// 加载地址与首选基址不同时先对磁盘映像应用基址重定位，避免 ASLR 引起的误报。
#[cfg(test)]
pub(crate) fn query_memscan(pid: u32) -> (DetailTable, Vec<MemScanInfo>) {
    query_memscan_inner(pid, None)
}

pub(crate) fn query_memscan_cancellable(
    pid: u32,
    cancel: &crate::services::background::CancelToken,
) -> (DetailTable, Vec<MemScanInfo>) {
    query_memscan_inner(pid, Some(cancel))
}

pub(crate) fn query_memscan_inner(
    pid: u32,
    cancel: Option<&crate::services::background::CancelToken>,
) -> (DetailTable, Vec<MemScanInfo>) {
    let cancelled = || cancel.is_some_and(|token| token.is_cancelled());
    const ROW_LIMIT: usize = 100_000;
    const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;

    let mut table = memscan_table();
    let mut records = Vec::new();
    let handle = match open_process_result(pid, true) {
        Ok(handle) => handle,
        Err(error) => {
            log::warn!("无法扫描进程模块内存：{error}；扫描结果将显示为空");
            return (table, records);
        }
    };
    let modules = collect_modules(pid);
    let parse_options = goblin::pe::options::ParseOptions::default()
        .with_parse_mode(goblin::options::ParseMode::Permissive)
        .with_parse_resources(false)
        .with_parse_tls_data(false);
    let mut compared_bytes = 0u64;
    let mut truncated = false;
    let mut skipped_runtime_modified = 0usize;
    'modules: for module in &modules {
        if cancelled() {
            break;
        }
        if module.base == 0 || module.path.trim().is_empty() {
            continue;
        }
        let path = module_dos_path(&module.path);
        let Ok(file) = fs::File::open(&path) else {
            continue;
        };
        let Ok(mapped) = (unsafe { memmap2::MmapOptions::new().map(&file) }) else {
            continue;
        };
        let Ok(pe) = goblin::pe::PE::parse_with_opts(&mapped, &parse_options) else {
            continue;
        };
        let relocations = collect_base_relocations(&pe);
        let iat_ranges = collect_iat_ranges(&pe);
        let module_display = if module.name.trim().is_empty() {
            path.rsplit(['\\', '/'])
                .next()
                .unwrap_or("")
                .trim()
                .to_owned()
        } else {
            module.name.clone()
        };
        if module_display.is_empty() {
            continue;
        }
        let loaded_size = if module.size == 0 {
            pe.header
                .optional_header
                .map(|header| header.windows_fields.size_of_image as u64)
                .unwrap_or(0)
        } else {
            module.size
        };
        for section in &pe.sections {
            if section.characteristics & IMAGE_SCN_MEM_EXECUTE == 0
                || section.characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0
            {
                continue;
            }
            let Some(expected) =
                expected_section_bytes(&mapped, section, &relocations, module.base, pe.image_base)
            else {
                continue;
            };
            let section_rva = section.virtual_address as u64;
            if section_rva >= loaded_size {
                continue;
            }
            let compare_len = expected
                .len()
                .min(loaded_size.saturating_sub(section_rva) as usize);
            if compare_len == 0 {
                continue;
            }
            let section_name = section.real_name.clone().unwrap_or_else(|| {
                String::from_utf8_lossy(&section.name)
                    .trim_end_matches('\0')
                    .trim()
                    .to_owned()
            });
            // Windows 11 的 .fothk 区段由加载器在映射时填入热补丁跳板，
            // 与磁盘文件必然不同，不属于第三方 Hook。
            if section_name.eq_ignore_ascii_case("fothk")
                || section_name.eq_ignore_ascii_case(".fothk")
            {
                continue;
            }
            let section_address = module.base.wrapping_add(section_rva);
            if detect_runtime_modified_section(
                handle.0,
                section_address,
                &expected[..compare_len],
                section_rva,
                &iat_ranges,
            )
            .is_some()
            {
                log::debug!("Memory scan skipped a runtime-modified section");
                skipped_runtime_modified += 1;
                continue;
            }
            let mut offset = 0usize;
            while offset < compare_len {
                if cancelled() {
                    break 'modules;
                }
                let chunk_len = (compare_len - offset).min(64 * 1024);
                let mut actual = vec![0u8; chunk_len];
                let mut read = 0usize;
                let ok = unsafe {
                    ReadProcessMemory(
                        handle.0,
                        section_address.wrapping_add(offset as u64) as *const c_void,
                        actual.as_mut_ptr().cast(),
                        chunk_len,
                        &mut read,
                    )
                };
                if ok != 0 && read > 0 {
                    let read = read.min(chunk_len);
                    compared_bytes += read as u64;
                    if expected[offset..offset + read] == actual[..read] {
                        offset += chunk_len;
                        continue;
                    }
                    for index in 0..read {
                        let origin = expected[offset + index];
                        let hooked = actual[index];
                        if origin == hooked {
                            continue;
                        }
                        if records.len() >= ROW_LIMIT {
                            truncated = true;
                            break 'modules;
                        }
                        let rva = section_rva + (offset + index) as u64;
                        if rva_in_iat_ranges(rva, &iat_ranges) {
                            continue;
                        }
                        let address = module.base.wrapping_add(rva);
                        let kind = "Inline-Hook".to_owned();
                        let name = format!("{module_display}+0x{rva:X}");
                        table.row_keys.push(records.len().to_string());
                        table.push(vec![
                            kind.clone(),
                            name.clone(),
                            format!("0x{address:X}"),
                            encode_hex_upper(&[origin]),
                            encode_hex_upper(&[hooked]),
                            String::new(),
                        ]);
                        records.push(MemScanInfo {
                            address,
                            origin,
                            hooked,
                        });
                    }
                }
                offset += chunk_len;
            }
        }
    }
    if records.is_empty() {
        if skipped_runtime_modified > 0 {
            log::debug!(
                "Memory scan: modules were packed or self-modified at runtime; showing empty list"
            );
        } else if compared_bytes == 0 {
            log::warn!("无法读取进程内存：权限不足或进程已退出；模块内存扫描结果将显示为空");
        } else {
            log::debug!("Memory scan: no differences from disk image");
        }
    }
    if truncated {
        log::warn!("Memory scan reached the row limit; results were truncated");
    } else {
        log::debug!("Memory scan: differing bytes found");
    }
    (table, records)
}

pub(crate) fn protect_text(protect: u32) -> String {
    protect_name(protect)
}

pub(crate) fn set_memory_protection(
    pid: u32,
    address: u64,
    size: u64,
    new_protect: u32,
) -> Result<(), BackendError> {
    let handle = Handle::new(unsafe {
        OpenProcess(PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, 0, pid)
    })
    .or_else(|_| {
        Handle::new(unsafe {
            OpenProcess(
                PROCESS_VM_OPERATION | PROCESS_QUERY_LIMITED_INFORMATION,
                0,
                pid,
            )
        })
    })
    .map_err(|error| BackendError::other(error.to_string()))?;
    let mut old = 0u32;
    let ok = unsafe {
        VirtualProtectEx(
            handle.0,
            address as usize as *const c_void,
            size as usize,
            new_protect,
            &mut old,
        )
    };
    if ok == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(())
    }
}

pub(crate) fn read_process_memory(
    pid: u32,
    address: u64,
    size: u64,
) -> Result<Vec<u8>, BackendError> {
    if size == 0 {
        return Ok(Vec::new());
    }
    if size > 512 * 1024 * 1024 {
        return Err(BackendError::other("内存区域过大"));
    }
    let handle =
        Handle::new(unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) })
            .or_else(|_| {
                Handle::new(unsafe {
                    OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)
                })
            })
            .map_err(|error| BackendError::other(error.to_string()))?;
    let mut output = vec![0u8; size as usize];
    let mut read_total = 0usize;
    while read_total < output.len() {
        let mut read = 0usize;
        let want = (output.len() - read_total).min(1024 * 1024);
        let ok = unsafe {
            ReadProcessMemory(
                handle.0,
                address.wrapping_add(read_total as u64) as *const c_void,
                output[read_total..].as_mut_ptr().cast(),
                want,
                &mut read,
            )
        };
        if ok == 0 || read == 0 {
            return Err(BackendError::last_os("Win32"));
        }
        read_total += read;
    }
    Ok(output)
}

pub(crate) fn module_export_map(path: &str) -> HashMap<u64, String> {
    let mut map = HashMap::new();
    let Ok(file) = fs::File::open(path) else {
        return map;
    };
    let Ok(mapped) = (unsafe { memmap2::MmapOptions::new().map(&file) }) else {
        return map;
    };
    let Ok(pe) = goblin::pe::PE::parse(&mapped) else {
        return map;
    };
    for export in &pe.exports {
        if let Some(name) = export.name
            && !name.is_empty()
            && export.rva != 0
        {
            map.entry(export.rva as u64)
                .or_insert_with(|| name.to_owned());
        }
    }
    map
}

/// Returns the loaded module containing `address`: `(name, path, base, size)`.
pub(crate) fn module_containing_address(
    pid: u32,
    address: u64,
) -> Option<(String, String, u64, u64)> {
    let modules = collect_modules(pid);
    modules
        .into_iter()
        .filter(|module| {
            module.base != 0
                && address >= module.base
                && address < module.base.saturating_add(module.size)
        })
        .max_by_key(|module| module.base)
        .map(|module| (module.name, module.path, module.base, module.size))
}

/// 查询进程保护级别（PS_PROTECTION 原始字节：Type = 低 3 位，Signer = 高 4 位）。
pub(crate) fn query_process_protection(pid: u32) -> Result<u8, BackendError> {
    let process = open_process_result(pid, false)
        .map_err(|error| BackendError::other(format!("OpenProcess: {error}")))?;
    let mut protection = 0u8;
    let mut returned = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            process.0,
            PROCESS_PROTECTION_INFORMATION_CLASS,
            (&mut protection as *mut u8).cast(),
            1,
            &mut returned,
        )
    };
    if status >= 0 {
        Ok(protection)
    } else {
        Err(BackendError::other(format!(
            "NtQueryInformationProcess(PROCESS_PROTECTION_INFORMATION): NTSTATUS 0x{:08X}",
            status as u32
        )))
    }
}

pub(crate) fn protection_level_label(raw: u8) -> String {
    if raw == 0 {
        return "None".into();
    }
    let kind = match raw & 0x07 {
        1 => "PPL",
        2 => "PP",
        _ => "Unknown",
    };
    let signer = match raw >> 4 {
        1 => "Authenticode",
        2 => "CodeGen",
        3 => "Antimalware",
        4 => "Lsa",
        5 => "Windows",
        6 => "WinTcb",
        7 => "System",
        8 => "App",
        _ => "Unknown",
    };
    format!("{kind}_{signer}")
}

pub(crate) fn collect_eprocess(protection: Option<u8>) -> DetailTable {
    let mut table = eprocess_table();
    let Some(raw) = protection else {
        return table;
    };
    let kind = match raw & 0x07 {
        0 => "None",
        1 => "Light (PPL)",
        2 => "Full (PP)",
        _ => "Unknown",
    };
    let signer = match raw >> 4 {
        0 => "None",
        1 => "Authenticode",
        2 => "CodeGen",
        3 => "Antimalware",
        4 => "Lsa",
        5 => "Windows",
        6 => "WinTcb",
        7 => "WinSystem",
        8 => "App",
        _ => "Unknown",
    };
    for (name, value, extra) in [
        (
            "Protection",
            format!(
                "0x{} ({})",
                encode_hex_upper(&[raw]),
                protection_level_label(raw)
            ),
            "PS_PROTECTION",
        ),
        ("Type", kind.to_owned(), ""),
        ("Signer", signer.to_owned(), ""),
    ] {
        table.row_keys.push(table.rows.len().to_string());
        table.push(vec!["-".into(), name.into(), value, extra.into()]);
    }
    table
}
