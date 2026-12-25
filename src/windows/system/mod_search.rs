//! “搜索模块/句柄”窗口的 Windows 搜索实现。

use crate::application::error::BackendError;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::domain::common::WildcardMatcher;

type CancelHook = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Default)]
pub struct ModSearchProgress {
    total: AtomicUsize,
    done: AtomicUsize,
    cancel: AtomicBool,
    cancel_hook: Option<CancelHook>,
}

impl ModSearchProgress {
    pub fn new() -> Self {
        Self::default()
    }

    /// 直接轮询外部取消源，避免为每个搜索任务额外起守护线程。
    pub fn with_cancel_hook(mut self, hook: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.cancel_hook = Some(Arc::new(hook));
        self
    }

    pub fn set_total(&self, total: usize) {
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn advance(&self) {
        self.done.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (usize, usize) {
        (
            self.done.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
        )
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || self.cancel_hook.as_ref().is_some_and(|hook| hook())
    }
}

/// `kind`: 0 = 模块和句柄，1 = 模块，2 = 句柄。
pub fn search(
    kind: usize,
    keyword: &str,
    workers: usize,
    progress: &ModSearchProgress,
) -> Result<Vec<Vec<String>>, BackendError> {
    let processes: Vec<(u32, String)> = crate::windows::process::process::snapshot_processes()
        .map_err(|error| BackendError::other(error.to_string()))?
        .into_iter()
        .map(|(pid, _, name)| (pid, name))
        .collect();
    let do_modules = matches!(kind, 0 | 1);
    let do_handles = matches!(kind, 0 | 2);
    let phases = usize::from(do_modules) + usize::from(do_handles);
    progress.set_total(processes.len() * phases);
    let matcher = WildcardMatcher::new(keyword, true);
    let mut rows = Vec::new();
    if do_modules {
        rows.extend(search_modules(&processes, &matcher, workers, progress));
    }
    if do_handles && !progress.is_cancelled() {
        let handles = crate::windows::process::process_handles::search_handles(
            &processes,
            keyword,
            workers,
            &|| progress.advance(),
            &|| progress.is_cancelled(),
        )
        .map_err(|error| BackendError::other(error.to_string()))?;
        for entry in handles {
            rows.push(vec![
                entry.pid.to_string(),
                entry.process,
                entry.kind,
                entry.name,
                format!("0x{:X}", entry.handle),
                format!("Access:0x{:X} Obj:0x{:016X}", entry.access, entry.object),
            ]);
        }
    }
    rows.sort_by_cached_key(|row| {
        (
            row.first()
                .and_then(|value| value.parse::<u32>().ok())
                .unwrap_or(0),
            row.get(2)
                .map(|value| value.to_ascii_lowercase())
                .unwrap_or_default(),
            row.get(3)
                .map(|value| value.to_ascii_lowercase())
                .unwrap_or_default(),
            row.get(4).cloned().unwrap_or_default(),
        )
    });
    Ok(rows)
}

fn search_pool(workers: usize) -> Option<Arc<rayon::ThreadPool>> {
    static POOL: OnceLock<Mutex<Option<(usize, Arc<rayon::ThreadPool>)>>> = OnceLock::new();
    let workers = crate::services::background::parallel_worker_limit(workers, 4);
    let slot = POOL.get_or_init(|| Mutex::new(None));
    let mut slot = slot.lock().unwrap_or_else(|error| error.into_inner());
    if let Some((count, pool)) = slot.as_ref()
        && *count == workers
    {
        return Some(Arc::clone(pool));
    }
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(workers)
        .thread_name(|index| format!("opensysview-modsearch-{index}"))
        .build()
        .ok()
        .map(Arc::new)?;
    *slot = Some((workers, Arc::clone(&pool)));
    Some(pool)
}

fn search_modules(
    processes: &[(u32, String)],
    matcher: &WildcardMatcher,
    workers: usize,
    progress: &ModSearchProgress,
) -> Vec<Vec<String>> {
    use rayon::prelude::*;
    if processes.is_empty() {
        return Vec::new();
    }
    let results = Mutex::new(Vec::new());
    let run = || {
        processes.par_iter().try_for_each(|(pid, process_name)| {
            let _permit = crate::services::background::acquire_work_permit();
            if progress.is_cancelled() {
                return Err(());
            }
            let mut local = Vec::new();
            let mut cancelled = false;
            for (module_name, path, base, _size) in
                crate::windows::process::process_details::list_process_modules(*pid)
            {
                if progress.is_cancelled() {
                    cancelled = true;
                    break;
                }
                if matcher.matches_any(&[
                    process_name.as_str(),
                    module_name.as_str(),
                    path.as_str(),
                ]) {
                    local.push(vec![
                        pid.to_string(),
                        process_name.clone(),
                        "Module".into(),
                        module_name,
                        format!("0x{base:X}"),
                        path,
                    ]);
                }
            }
            progress.advance();
            if !local.is_empty() {
                results
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .extend(local);
            }
            if cancelled { Err(()) } else { Ok(()) }
        })
    };
    let pool = search_pool(workers);
    if let Some(pool) = pool {
        let _ = pool.install(run);
    } else {
        let _ = run();
    }
    results
        .into_inner()
        .unwrap_or_else(|error| error.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_search_finds_loaded_ntdll_in_current_process() {
        let processes = vec![(std::process::id(), "self".to_owned())];
        let matcher = WildcardMatcher::new("ntdll", true);
        let progress = ModSearchProgress::new();
        progress.set_total(processes.len());
        let rows = search_modules(&processes, &matcher, 1, &progress);
        assert!(
            rows.iter()
                .any(|row| row[3].eq_ignore_ascii_case("ntdll.dll"))
        );
        assert_eq!(progress.snapshot(), (1, 1));
    }

    #[test]
    fn handle_search_reports_progress_for_current_process() {
        // Keep a deterministic Process handle to this process open: test binaries do not
        // always carry one, and the search below asserts that a Process-kind handle is found.
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_DUP_HANDLE};
        let pid = std::process::id();
        let self_process =
            crate::windows::Handle::new(unsafe { OpenProcess(PROCESS_DUP_HANDLE, 0, pid) })
                .expect("open current process handle");
        let processes = vec![(pid, "self".to_owned())];
        let processed = AtomicUsize::new(0);
        let cancelled = AtomicBool::new(false);
        let rows = crate::windows::process::process_handles::search_handles(
            &processes,
            "Process",
            1,
            &|| {
                processed.fetch_add(1, Ordering::Relaxed);
            },
            &|| cancelled.load(Ordering::Relaxed),
        )
        .unwrap();
        assert_eq!(processed.load(Ordering::Relaxed), 1);
        assert!(rows.iter().any(|row| row.kind == "Process"));
        drop(self_process);
    }
}
