//! 进程模块枚举与地址归属辅助。

use super::*;

pub(super) fn collect_modules(pid: u32) -> Vec<ModuleInfo> {
    let mut modules = Vec::new();
    let snapshot = match Handle::new(unsafe {
        CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid)
    }) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            log::warn!("无法枚举进程模块：{error}；模块列表将显示为空");
            return modules;
        }
    };
    let mut entry = MODULEENTRY32W {
        dwSize: size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Module32FirstW(snapshot.0, &mut entry) } == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
            log::warn!("无法枚举进程模块：{error}；模块列表将显示为空");
        }
        return modules;
    }
    loop {
        modules.push(ModuleInfo {
            name: wide_buf_to_string(&entry.szModule),
            base: entry.modBaseAddr as usize as u64,
            size: entry.modBaseSize as u64,
            path: wide_buf_to_string(&entry.szExePath),
            load_time: String::new(),
        });
        if unsafe { Module32NextW(snapshot.0, &mut entry) } == 0 {
            break;
        }
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
        log::warn!("枚举进程模块中断：{error}；模块列表可能不完整");
    }
    modules
}

pub(super) fn attach_load_times(
    modules: &mut [ModuleInfo],
    peb_address: usize,
    process: Option<&Handle>,
) {
    let Some(process) = process.filter(|_| peb_address != 0) else {
        return;
    };
    let ldr = read_mem::<usize>(process.0, peb_address + 0x18).unwrap_or(0);
    if ldr == 0 {
        return;
    }
    let head = ldr + 0x10;
    let mut link = read_mem::<usize>(process.0, head).unwrap_or(0);
    for _ in 0..4096 {
        if link == 0 || link == head {
            break;
        }
        let base = read_mem::<u64>(process.0, link + 0x30).unwrap_or(0);
        let load_time = read_mem::<u64>(process.0, link + 0x100).unwrap_or(0);
        if base != 0
            && load_time != 0
            && let Some(module) = modules.iter_mut().find(|module| module.base == base)
        {
            module.load_time = format_local_filetime_dash(load_time);
        }
        let next = read_mem::<usize>(process.0, link).unwrap_or(0);
        if next == link {
            break;
        }
        link = next;
    }
}

pub(crate) fn list_process_modules(pid: u32) -> Vec<(String, String, u64, u64)> {
    collect_modules(pid)
        .into_iter()
        .map(|module| (module.name, module.path, module.base, module.size))
        .collect()
}

pub(super) fn module_for_address(
    modules: &[ModuleInfo],
    address: u64,
) -> Option<(String, String, u64)> {
    modules
        .iter()
        .filter(|m| m.base != 0 && address >= m.base && address < m.base.saturating_add(m.size))
        .max_by_key(|m| m.base)
        .map(|m| (m.name.clone(), m.path.clone(), address - m.base))
}
