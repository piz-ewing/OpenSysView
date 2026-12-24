//! 系统线程枚举：使用 NtQuerySystemInformation 获取 System Idle/System 线程。

use crate::windows::kernel::drivers::driver_modules;
use crate::windows::process::process_details::{query_process_threads, thread_state_text};

pub fn system_threads() -> Vec<Vec<String>> {
    let modules = match driver_modules() {
        Ok(modules) => modules,
        Err(error) => {
            log::warn!("无法获取驱动模块列表：{error}；系统线程的模块归属将显示为 '-'");
            Vec::new()
        }
    };
    let mut threads = Vec::new();
    for pid in [0u32, 4u32] {
        let entries = query_process_threads(pid);
        let mut tids: Vec<u32> = entries.keys().copied().collect();
        tids.sort_unstable();
        for tid in tids {
            let info = entries[&tid];
            let module = modules.iter().find(|module| {
                let base = module.base;
                let end = base.saturating_add(module.size as u64);
                info.start_address >= base && info.start_address < end
            });
            let (path, company, description) = match module {
                Some(module) => (
                    module.path.clone(),
                    module.company.clone(),
                    module.description.clone(),
                ),
                None => ("-".into(), String::new(), String::new()),
            };
            threads.push(vec![
                "-".into(),
                tid.to_string(),
                info.base_priority.to_string(),
                info.context_switches.to_string(),
                thread_state_text(info.state, info.wait_reason),
                if info.start_address == 0 {
                    "-".into()
                } else {
                    format!("0x{:X}", info.start_address)
                },
                path,
                company,
                description,
            ]);
        }
    }
    threads
}
