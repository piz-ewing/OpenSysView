use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use crate::domain::signature::{
    SignatureBatchItem, SignatureResult, SignatureStatus, normalize_signature_path,
};
use crate::services::background::CancelToken;

const CACHE_CAPACITY: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SignatureCacheKey {
    normalized_path: String,
    size: u64,
    modified_ns: u128,
}

impl SignatureCacheKey {
    pub fn from_path(path: &str) -> io::Result<Self> {
        let metadata = fs::metadata(path)?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a regular file",
            ));
        }
        let modified_ns = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        Ok(Self {
            normalized_path: normalize_signature_path(path),
            size: metadata.len(),
            modified_ns,
        })
    }
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<SignatureCacheKey, SignatureResult>,
    order: VecDeque<SignatureCacheKey>,
}

#[derive(Default)]
pub struct SignatureCache {
    state: Mutex<CacheState>,
}

impl SignatureCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn shared() -> &'static Self {
        static CACHE: OnceLock<SignatureCache> = OnceLock::new();
        CACHE.get_or_init(SignatureCache::new)
    }

    pub fn get(&self, key: &SignatureCacheKey) -> Option<SignatureResult> {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let result = state.entries.get(key).cloned()?;
        if let Some(position) = state.order.iter().position(|entry| entry == key) {
            state.order.remove(position);
        }
        state.order.push_back(key.clone());
        Some(result)
    }

    pub fn insert(&self, key: SignatureCacheKey, result: SignatureResult) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.entries.remove(&key).is_none() {
            while state.order.len() >= CACHE_CAPACITY {
                if let Some(oldest) = state.order.pop_front() {
                    state.entries.remove(&oldest);
                }
            }
        } else {
            state.order.retain(|entry| entry != &key);
        }
        state.order.push_back(key.clone());
        state.entries.insert(key, result);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state.entries.len()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignatureProgressSnapshot {
    pub total: usize,
    pub completed: usize,
    pub current: String,
    pub cancelled: bool,
}

pub struct SignatureBatchProgress {
    total: AtomicUsize,
    completed: AtomicUsize,
    current: Mutex<String>,
    cancelled: AtomicBool,
}

impl SignatureBatchProgress {
    pub fn new(total: usize) -> Self {
        Self {
            total: AtomicUsize::new(total),
            completed: AtomicUsize::new(0),
            current: Mutex::new(String::new()),
            cancelled: AtomicBool::new(false),
        }
    }

    pub fn set_total(&self, total: usize) {
        self.total.store(total, Ordering::Relaxed);
    }

    pub fn set_current(&self, path: &str) {
        *self
            .current
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = path.to_owned();
    }

    pub fn advance(&self) {
        self.completed.fetch_add(1, Ordering::Relaxed);
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> SignatureProgressSnapshot {
        SignatureProgressSnapshot {
            total: self.total.load(Ordering::Relaxed),
            completed: self.completed.load(Ordering::Relaxed),
            current: self
                .current
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
            cancelled: self.is_cancelled(),
        }
    }
}

struct PendingPath {
    normalized: String,
    display: String,
    key: io::Result<SignatureCacheKey>,
}

fn cacheable_signature_status(status: SignatureStatus) -> bool {
    !matches!(
        status,
        SignatureStatus::Inaccessible | SignatureStatus::VerifyFailed
    )
}

pub fn verify_signatures(
    paths: &[String],
    progress: Option<&SignatureBatchProgress>,
    cancel: Option<&CancelToken>,
) -> Vec<SignatureBatchItem> {
    verify_signatures_with_cache(SignatureCache::shared(), paths, progress, cancel)
}

pub fn verify_signatures_with_cache(
    cache: &SignatureCache,
    paths: &[String],
    progress: Option<&SignatureBatchProgress>,
    cancel: Option<&CancelToken>,
) -> Vec<SignatureBatchItem> {
    let mut seen = HashSet::new();
    let mut pending = Vec::new();
    for raw in paths {
        let display = raw.trim().trim_matches('"').to_owned();
        let normalized = normalize_signature_path(&display);
        if !seen.insert(normalized.clone()) {
            continue;
        }
        let key = SignatureCacheKey::from_path(&display);
        pending.push(PendingPath {
            normalized,
            display,
            key,
        });
    }
    if let Some(progress) = progress {
        progress.set_total(pending.len());
    }

    let is_cancelled = || {
        cancel.is_some_and(CancelToken::is_cancelled)
            || progress.is_some_and(SignatureBatchProgress::is_cancelled)
    };

    let mut results = Vec::with_capacity(pending.len());
    for pending in pending {
        if is_cancelled() {
            if let Some(progress) = progress {
                progress.cancel();
            }
            break;
        }
        if let Some(progress) = progress {
            progress.set_current(&pending.display);
        }
        let item = match &pending.key {
            Err(error) => SignatureBatchItem {
                path: if pending.display.is_empty() {
                    pending.normalized
                } else {
                    pending.display.clone()
                },
                result: SignatureResult::inaccessible(if pending.display.is_empty() {
                    "path is empty".to_owned()
                } else {
                    format!("{}: {error}", pending.display)
                }),
                cached: false,
            },
            Ok(key) => {
                if let Some(result) = cache.get(key) {
                    SignatureBatchItem {
                        path: pending.display,
                        result,
                        cached: true,
                    }
                } else {
                    let result = crate::windows::process::process_ops::verify_file_signature(
                        &pending.display,
                    );
                    if cacheable_signature_status(result.status) {
                        cache.insert(key.clone(), result.clone());
                    }
                    SignatureBatchItem {
                        path: pending.display,
                        result,
                        cached: false,
                    }
                }
            }
        };
        results.push(item);
        if let Some(progress) = progress {
            progress.advance();
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    fn temp_file(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "opensysview-signature-{name}-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|time| time.as_nanos())
                .unwrap_or(0)
        ));
        let mut file = fs::File::create(&path).unwrap();
        file.write_all(b"not a signed executable").unwrap();
        path
    }

    #[test]
    fn failed_and_inaccessible_statuses_are_not_cached() {
        let cache = SignatureCache::new();
        let key = SignatureCacheKey {
            normalized_path: r"c:\retry\sample.exe".to_owned(),
            size: 1,
            modified_ns: 0,
        };
        for status in [
            SignatureStatus::Valid,
            SignatureStatus::Unsigned,
            SignatureStatus::Invalid,
        ] {
            assert!(cacheable_signature_status(status));
        }
        for status in [SignatureStatus::Inaccessible, SignatureStatus::VerifyFailed] {
            assert!(!cacheable_signature_status(status));
        }
        cache.insert(key.clone(), SignatureResult::unsigned(None));
        assert!(cache.get(&key).is_some());
    }

    #[test]
    fn cache_evicts_least_recently_used_entry_at_capacity() {
        let cache = SignatureCache::new();
        let key = |index: usize| SignatureCacheKey {
            normalized_path: format!(r"c:\cache\{index}.exe"),
            size: index as u64,
            modified_ns: 0,
        };
        let first = key(0);
        for index in 0..CACHE_CAPACITY {
            cache.insert(key(index), SignatureResult::unsigned(None));
        }
        assert_eq!(cache.len(), CACHE_CAPACITY);
        assert!(cache.get(&first).is_some());
        cache.insert(key(CACHE_CAPACITY), SignatureResult::unsigned(None));
        assert_eq!(cache.len(), CACHE_CAPACITY);
        assert!(cache.get(&first).is_some());
        assert!(cache.get(&key(1)).is_none());
    }

    #[test]
    fn batch_deduplicates_paths_and_reuses_cache() {
        let cache = SignatureCache::new();
        let file = temp_file("batch");
        let display = file.to_string_lossy().to_string();
        let alternate = display.to_uppercase();
        let progress = SignatureBatchProgress::new(2);

        let first = verify_signatures_with_cache(
            &cache,
            &[display.clone(), alternate.clone()],
            Some(&progress),
            None,
        );
        assert_eq!(first.len(), 1);
        assert!(!first[0].cached);
        assert_eq!(progress.snapshot().total, 1);
        assert_eq!(progress.snapshot().completed, 1);

        let second = verify_signatures_with_cache(&cache, &[display], None, None);
        assert_eq!(second.len(), 1);
        assert!(second[0].cached);
        assert_eq!(second[0].result, first[0].result);
        fs::remove_file(file).unwrap();
    }

    #[test]
    fn cancelled_batch_keeps_completed_results() {
        let cache = SignatureCache::new();
        let first = temp_file("cancel-a");
        let second = temp_file("cancel-b");
        let paths = vec![
            first.to_string_lossy().to_string(),
            second.to_string_lossy().to_string(),
        ];
        let cancel = CancelToken::new();
        cancel.cancel();
        let progress = SignatureBatchProgress::new(2);
        let results = verify_signatures_with_cache(&cache, &paths, Some(&progress), Some(&cancel));
        assert!(results.is_empty());
        assert!(progress.snapshot().cancelled);
        fs::remove_file(first).unwrap();
        fs::remove_file(second).unwrap();
    }

    #[test]
    fn empty_and_missing_paths_are_inaccessible() {
        let cache = SignatureCache::new();
        let missing = format!(r"Z:\OpenSysView\missing-{}.exe", std::process::id());
        let paths = vec![String::new(), missing, String::new()];
        let results = verify_signatures_with_cache(&cache, &paths, None, None);
        assert_eq!(results.len(), 2);
        assert!(
            results
                .iter()
                .all(|item| item.result.status == SignatureStatus::Inaccessible)
        );
        assert!(results.iter().all(|item| !item.cached));
    }
}
