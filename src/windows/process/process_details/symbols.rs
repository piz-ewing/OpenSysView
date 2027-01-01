//! 进程/驱动/内核模块的符号缓存与 PDB 下载、解析。

use super::*;
use crate::application::error::BackendError;

const MAX_SYMBOL_DOWNLOAD_BYTES: u64 = 512 * 1024 * 1024;

fn is_reserved_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name);
    if stem.is_empty() {
        return false;
    }
    let upper = stem.to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let bytes = upper.as_bytes();
    bytes.len() == 4
        && (bytes.starts_with(b"COM") || bytes.starts_with(b"LPT"))
        && (b'1'..=b'9').contains(&bytes[3])
}

pub(crate) fn valid_pdb_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 63 {
        return false;
    }
    if name == "." || name.ends_with('.') || name.contains("..") {
        return false;
    }
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return false;
    }
    !is_reserved_device_name(name)
}

pub(crate) fn valid_pdb_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 64 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn is_http_symbol_url(url: &str) -> bool {
    crate::http_client::parse_http_url(url).is_some()
}

fn validate_symbol_url(url: &str) -> Result<(), BackendError> {
    if is_http_symbol_url(url) {
        Ok(())
    } else {
        Err(BackendError::Other(
            "symbol download requires an HTTP or HTTPS URL".into(),
        ))
    }
}

fn checked_download_total(current: u64, incoming: usize) -> Result<u64, BackendError> {
    let next = current
        .checked_add(incoming as u64)
        .ok_or_else(|| BackendError::Other("symbol download size overflow".into()))?;
    if next > MAX_SYMBOL_DOWNLOAD_BYTES {
        return Err(BackendError::Other(format!(
            "symbol download exceeds maximum size of {MAX_SYMBOL_DOWNLOAD_BYTES} bytes"
        )));
    }
    Ok(next)
}

fn symbol_cache_root(cache_dir: &str) -> std::path::PathBuf {
    let expanded = crate::windows::expand_windows_env(cache_dir.trim());
    if expanded.trim().is_empty() {
        std::env::temp_dir().join("OpenSysView").join("symbols")
    } else {
        std::path::PathBuf::from(expanded)
    }
}

fn pdb70_record(module_path: &str) -> Result<(String, String), BackendError> {
    let file =
        fs::File::open(module_path).map_err(|error| BackendError::io("open module", error))?;
    let mapped = unsafe { memmap2::MmapOptions::new().map(&file) }
        .map_err(|error| BackendError::io("map module", error))?;
    let pe =
        goblin::pe::PE::parse(&mapped).map_err(|error| BackendError::Parse(error.to_string()))?;
    let Some(debug) = pe
        .debug_data
        .as_ref()
        .and_then(|data| data.codeview_pdb70_debug_info)
    else {
        return Err(BackendError::not_found("pdb_debug_info"));
    };
    let raw = String::from_utf8_lossy(debug.filename);
    let raw = raw.trim_end_matches('\0').trim();
    let pdb_name = raw.rsplit(['\\', '/']).next().unwrap_or(raw).trim();
    if !valid_pdb_name(pdb_name) {
        return Err(BackendError::invalid_request("pdb_name"));
    }
    let signature = &debug.signature;
    let key = crate::domain::pdb::pdb_key(signature, debug.age);
    if !valid_pdb_key(&key) {
        return Err(BackendError::invalid_request("pdb_key"));
    }
    Ok((pdb_name.to_owned(), key))
}

const URL_SEGMENT_SET: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

fn url_encode_segment(input: &str) -> String {
    percent_encoding::utf8_percent_encode(input, URL_SEGMENT_SET).to_string()
}

fn download_file_with_progress(
    url: &str,
    destination: &std::path::Path,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<tempfile::NamedTempFile, BackendError> {
    use std::io::Write as _;
    validate_symbol_url(url)?;
    let parent = destination
        .parent()
        .ok_or_else(|| BackendError::invalid_request("path"))?;
    fs::create_dir_all(parent)
        .map_err(|error| BackendError::io("create symbol cache directory", error))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| BackendError::io("create symbol temp file", error))?;
    let client = crate::http_client::long_client()
        .map_err(|error| BackendError::other(format!("symbol http client: {error}")))?;
    let mut response = client
        .get(url)
        .send()
        .map_err(|error| BackendError::other(format!("symbol download request: {error}")))?
        .error_for_status()
        .map_err(|error| BackendError::other(format!("symbol download status: {error}")))?;
    if !is_http_symbol_url(response.url().as_str()) {
        return Err(BackendError::Other(
            "symbol download redirected to a non-HTTP(S) URL".into(),
        ));
    }
    let total_bytes = response.content_length();
    if total_bytes.is_some_and(|length| length > MAX_SYMBOL_DOWNLOAD_BYTES) {
        return Err(BackendError::Other(format!(
            "symbol download exceeds maximum size of {MAX_SYMBOL_DOWNLOAD_BYTES} bytes"
        )));
    }
    let mut first = Vec::new();
    let mut total = 0u64;
    {
        let mut writer = std::io::BufWriter::new(temp.as_file_mut());
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = response
                .read(&mut buffer)
                .map_err(|error| BackendError::io("read symbol response", error))?;
            if read == 0 {
                break;
            }
            let chunk = &buffer[..read];
            if total == 0 {
                first.extend_from_slice(chunk);
            }
            let next_total = checked_download_total(total, read)?;
            writer
                .write_all(chunk)
                .map_err(|error| BackendError::io("write symbol temp file", error))?;
            total = next_total;
            on_progress(total, total_bytes);
        }
        writer
            .flush()
            .map_err(|error| BackendError::io("flush symbol temp file", error))?;
    }
    temp.as_file()
        .sync_all()
        .map_err(|error| BackendError::io("sync symbol temp file", error))?;
    if total == 0
        || !(first.starts_with(b"Microsoft C/C++ MSF 7.00")
            || first.starts_with(b"Microsoft C/C++ program database 2.00"))
    {
        return Err(BackendError::Parse(
            "symbol server did not return a valid PDB file".into(),
        ));
    }
    Ok(temp)
}

pub(crate) fn valid_pdb_file(path: &std::path::Path) -> bool {
    let mut header = [0u8; 56];
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let Ok(read) = file.read(&mut header) else {
        return false;
    };
    if read < 24 {
        return false;
    }
    if header.starts_with(b"Microsoft C/C++ MSF 7.00") {
        if read < 56 {
            return false;
        }
        let block_size = u32::from_le_bytes(header[32..36].try_into().unwrap());
        let num_blocks = u32::from_le_bytes(header[40..44].try_into().unwrap());
        let valid_block = block_size >= 512 && block_size <= 65_536 && block_size.is_power_of_two();
        let expected = u64::from(block_size) * u64::from(num_blocks);
        return valid_block
            && num_blocks > 0
            && file.metadata().is_ok_and(|meta| meta.len() >= expected);
    }
    header.starts_with(b"Microsoft C/C++ program database 2.00")
}

fn pdb_hash_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut name = path
        .file_name()
        .map(|name| name.to_os_string())
        .unwrap_or_default();
    name.push(".sha256");
    path.with_file_name(name)
}

fn file_sha256(path: &std::path::Path) -> Result<String, BackendError> {
    let mut file =
        fs::File::open(path).map_err(|error| BackendError::io("open symbol file", error))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| BackendError::io("read symbol file", error))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

static PDB_HASH_CACHE: std::sync::LazyLock<Mutex<HashMap<std::path::PathBuf, CachedPdbHash>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone)]
struct CachedPdbHash {
    file_len: u64,
    modified: Option<std::time::SystemTime>,
    sha256: String,
}

fn cached_file_sha256(path: &std::path::Path) -> Result<String, BackendError> {
    let metadata =
        fs::metadata(path).map_err(|error| BackendError::io("stat symbol file", error))?;
    let modified = metadata.modified().ok();
    if modified.is_some() {
        let cache = PDB_HASH_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = cache.get(path)
            && entry.file_len == metadata.len()
            && entry.modified == modified
        {
            return Ok(entry.sha256.clone());
        }
    }
    let sha256 = file_sha256(path)?;
    if modified.is_some() {
        PDB_HASH_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(
                path.to_path_buf(),
                CachedPdbHash {
                    file_len: metadata.len(),
                    modified,
                    sha256: sha256.clone(),
                },
            );
    }
    Ok(sha256)
}

fn invalidate_cached_hash(path: &std::path::Path) {
    PDB_HASH_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(path);
}

fn valid_cached_pdb(path: &std::path::Path) -> bool {
    if !valid_pdb_file(path) {
        return false;
    }
    let Ok(expected) = fs::read_to_string(pdb_hash_path(path)) else {
        return false;
    };
    let expected = expected.trim();
    if expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return false;
    }
    cached_file_sha256(path).is_ok_and(|actual| actual.eq_ignore_ascii_case(expected))
}

fn pdb_cache_destination_in_root(
    module_path: &str,
    root: &std::path::Path,
) -> Result<(String, String, std::path::PathBuf), BackendError> {
    let (pdb_name, key) = pdb70_record(module_path)?;
    if !valid_pdb_name(&pdb_name) {
        return Err(BackendError::invalid_request("pdb_name"));
    }
    if !valid_pdb_key(&key) {
        return Err(BackendError::invalid_request("pdb_key"));
    }
    let directory = root.join(&pdb_name).join(&key);
    let destination = directory.join(&pdb_name);
    Ok((pdb_name, key, destination))
}

fn pdb_cache_destination(
    module_path: &str,
    cache_dir: &str,
) -> Result<(String, String, std::path::PathBuf), BackendError> {
    let root = symbol_cache_root(cache_dir);
    pdb_cache_destination_in_root(module_path, &root)
}

fn cached_pdb_for_module(module_path: &str, cache_dir: &str) -> Option<std::path::PathBuf> {
    let root = symbol_cache_root(cache_dir);
    let Ok((_pdb_name, _key, destination)) = pdb_cache_destination_in_root(module_path, &root)
    else {
        return None;
    };
    valid_cached_pdb(&destination).then_some(destination)
}

fn symbol_servers_from_environment() -> Vec<String> {
    let Ok(path) = std::env::var("_NT_SYMBOL_PATH") else {
        return Vec::new();
    };
    let mut servers = Vec::new();
    for entry in path.split(';') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let server = if entry
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("srv*"))
        {
            let parts: Vec<&str> = entry.get(4..).unwrap_or("").split('*').collect();
            parts.last().copied().unwrap_or("").trim()
        } else if crate::windows::support::url_util::is_http_url(entry) {
            entry
        } else {
            continue;
        };
        let Some(server) = crate::windows::support::url_util::http_base(server) else {
            continue;
        };
        if !is_http_symbol_url(server) {
            continue;
        }
        if !servers
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(server))
        {
            servers.push(server.to_owned());
        }
    }
    servers
}

fn download_pdb(
    pdb_name: &str,
    key: &str,
    destination: &std::path::Path,
    symbol_repo: usize,
) -> Result<tempfile::NamedTempFile, BackendError> {
    download_pdb_with_progress(pdb_name, key, destination, symbol_repo, &mut |_, _| {})
}

fn download_pdb_with_progress(
    pdb_name: &str,
    key: &str,
    destination: &std::path::Path,
    symbol_repo: usize,
    on_progress: &mut dyn FnMut(u64, Option<u64>),
) -> Result<tempfile::NamedTempFile, BackendError> {
    if !valid_pdb_name(pdb_name) {
        return Err(BackendError::invalid_request("pdb_name"));
    }
    if !valid_pdb_key(key) {
        return Err(BackendError::invalid_request("pdb_key"));
    }
    let mut servers = symbol_servers_from_environment();
    if servers.is_empty() {
        let symbols = &crate::services::defaults::load().symbols;
        servers = if symbol_repo == 1 {
            vec![
                symbols.microsoft_server.clone(),
                symbols.cn_mirror_server.clone(),
            ]
        } else {
            vec![
                symbols.cn_mirror_server.clone(),
                symbols.microsoft_server.clone(),
            ]
        };
    }
    servers.retain(|server| !server.trim().is_empty());
    let encoded_name = url_encode_segment(pdb_name);
    let encoded_key = url_encode_segment(key);
    let mut last_error = BackendError::other("no symbol server configured");
    for server in &servers {
        if !is_http_symbol_url(server) {
            last_error = BackendError::Other(
                "symbol download requires an HTTP or HTTPS URL".into(),
            );
            log::warn!("跳过非 HTTP(S) 符号源");
            continue;
        }
        let url = format!("{server}/{encoded_name}/{encoded_key}/{encoded_name}");
        log::debug!("开始下载符号文件");
        match download_file_with_progress(&url, destination, on_progress) {
            Ok(temp) => return Ok(temp),
            Err(error) => {
                log::warn!("符号文件下载失败：{error}");
                last_error = error;
            }
        }
    }
    Err(last_error)
}

/// 每个 PDB 缓存目标一把锁：多个窗口/进程同时加载同一模块时，只允许一个后台任务
/// 下载并写入缓存，其余任务等待后直接复用校验通过的缓存文件。
fn pdb_download_lock(destination: &std::path::Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<std::path::PathBuf, std::sync::Weak<Mutex<()>>>>> =
        OnceLock::new();
    let locks = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = locks
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(lock) = guard.get(destination).and_then(std::sync::Weak::upgrade) {
        return lock;
    }
    guard.retain(|_, weak| weak.strong_count() > 0);
    let lock = Arc::new(Mutex::new(()));
    guard.insert(destination.to_path_buf(), Arc::downgrade(&lock));
    lock
}

fn ensure_pdb_cached(
    module_path: &str,
    cache_dir: &str,
    symbol_repo: usize,
) -> Result<std::path::PathBuf, BackendError> {
    let (pdb_name, key, destination) = pdb_cache_destination(module_path, cache_dir)?;
    if valid_cached_pdb(&destination) {
        return Ok(destination);
    }
    let lock = pdb_download_lock(&destination);
    let _guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if valid_cached_pdb(&destination) {
        return Ok(destination);
    }
    let directory = destination
        .parent()
        .ok_or_else(|| BackendError::invalid_request("path"))?
        .to_path_buf();
    fs::create_dir_all(&directory)
        .map_err(|error| BackendError::io("create symbol cache directory", error))?;
    let temp = download_pdb(&pdb_name, &key, &destination, symbol_repo)?;
    commit_downloaded_pdb(temp, &destination)?;
    Ok(destination)
}

fn commit_downloaded_pdb(
    temp: tempfile::NamedTempFile,
    destination: &std::path::Path,
) -> Result<(), BackendError> {
    if !valid_pdb_file(temp.path()) {
        return Err(BackendError::Parse(
            "downloaded PDB file structure is incomplete".into(),
        ));
    }
    let hash = file_sha256(temp.path())?;
    temp.persist(destination)
        .map_err(|error| BackendError::io("replace symbol cache", error.error))?;
    invalidate_cached_hash(destination);
    let hash_path = pdb_hash_path(destination);
    crate::services::atomic_file::atomic_write(&hash_path, format!("{hash}\r\n").as_bytes())
        .map_err(|error| BackendError::io("write symbol hash", error))?;
    Ok(())
}

/// 弱加载：只有缓存中已经存在对应 PDB 时才解析符号，绝不触发下载。
/// 返回 `Ok(None)` 表示缓存缺失或模块不含可缓存的调试信息。
pub fn module_ranges(pid: u32) -> Vec<(String, String, u64, u64)> {
    collect_modules(pid)
        .into_iter()
        .map(|module| (module.name, module.path, module.base, module.size))
        .collect()
}

pub fn resolve_symbols_from_cache(
    pid: u32,
    path: &str,
    module_base: u64,
    module_size: u64,
    addresses: &[u64],
    cache_dir: &str,
) -> Result<Option<Vec<(u64, Option<String>)>>, BackendError> {
    let Ok((_pdb_name, _key, destination)) = pdb_cache_destination(path, cache_dir) else {
        return Ok(None);
    };
    if !valid_cached_pdb(&destination) {
        return Ok(None);
    }
    let search_dir = destination
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default();
    resolve_symbols_with_path(
        pid,
        path,
        module_base,
        module_size,
        addresses,
        Some(&search_dir),
    )
    .map(Some)
}

pub fn resolve_symbols_with_cache(
    pid: u32,
    path: &str,
    module_base: u64,
    module_size: u64,
    addresses: &[u64],
    cache_dir: &str,
    symbol_repo: usize,
) -> Result<Vec<(u64, Option<String>)>, BackendError> {
    let pdb_path = ensure_pdb_cached(path, cache_dir, symbol_repo)?;
    let search_dir = pdb_path
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default();
    resolve_symbols_with_path(
        pid,
        path,
        module_base,
        module_size,
        addresses,
        Some(&search_dir),
    )
}

fn resolve_symbols_with_path(
    pid: u32,
    path: &str,
    module_base: u64,
    module_size: u64,
    addresses: &[u64],
    search_path: Option<&str>,
) -> Result<Vec<(u64, Option<String>)>, BackendError> {
    if path.trim().is_empty() {
        return Err(BackendError::other("模块路径为空"));
    }
    let process =
        open_process_for_token(pid).map_err(|error| BackendError::other(error.to_string()))?;
    resolve_symbols_with_handle(
        process.0,
        path,
        module_base,
        module_size,
        addresses,
        search_path,
    )
}

/// DbgHelp 是单线程 API；线程栈回溯与后台符号解析必须共用同一把锁。
static DBGHELP_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn dbghelp_guard() -> std::sync::MutexGuard<'static, ()> {
    DBGHELP_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn resolve_symbols_with_handle(
    process: HANDLE,
    path: &str,
    module_base: u64,
    module_size: u64,
    addresses: &[u64],
    search_path: Option<&str>,
) -> Result<Vec<(u64, Option<String>)>, BackendError> {
    if path.trim().is_empty() {
        return Err(BackendError::other("模块路径为空"));
    }
    let _dbghelp_guard = dbghelp_guard();
    unsafe {
        SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_UNDNAME);
        let search_wide = search_path
            .filter(|value| !value.trim().is_empty())
            .map(wide);
        let search_ptr = search_wide
            .as_ref()
            .map(|value| value.as_ptr())
            .unwrap_or(ptr::null());
        if SymInitializeW(process, search_ptr, 0) == 0 {
            return Err(BackendError::last_os("Win32"));
        }
        let wide_path = wide(path);
        let module = SymLoadModuleExW(
            process,
            ptr::null_mut(),
            wide_path.as_ptr(),
            ptr::null(),
            module_base,
            module_size.min(u32::MAX as u64) as u32,
            ptr::null(),
            0,
        );
        if module == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(0) {
                SymCleanup(process);
                return Err(BackendError::other(error.to_string()));
            }
        }
        const SYMBOL_STORAGE_SIZE: usize = size_of::<SYMBOL_INFOW>() + 1024 * 2;
        #[repr(C, align(16))]
        struct SymbolStorage([std::mem::MaybeUninit<u8>; SYMBOL_STORAGE_SIZE]);
        let mut storage = SymbolStorage([std::mem::MaybeUninit::uninit(); SYMBOL_STORAGE_SIZE]);
        let symbol = storage.0.as_mut_ptr().cast::<SYMBOL_INFOW>();
        let mut results = Vec::with_capacity(addresses.len());
        for &address in addresses {
            (*symbol).SizeOfStruct = size_of::<SYMBOL_INFOW>() as u32;
            (*symbol).NameLen = 0;
            (*symbol).MaxNameLen = 1024;
            let mut displacement = 0u64;
            let ok = SymFromAddrW(process, address, &mut displacement, symbol);
            let name = if ok != 0 {
                let length = ((*symbol).NameLen as usize).min(1024);
                let name = String::from_utf16_lossy(slice::from_raw_parts(
                    (*symbol).Name.as_ptr(),
                    length,
                ));
                Some(if displacement > 0 {
                    format!("{name}+0x{displacement:X}")
                } else {
                    name
                })
            } else {
                None
            };
            results.push((address, name));
        }
        SymCleanup(process);
        Ok(results)
    }
}

fn resolve_kernel_symbols_with_path(
    path: &str,
    module_base: u64,
    module_size: u64,
    addresses: &[u64],
    search_path: Option<&str>,
) -> Result<Vec<(u64, Option<String>)>, BackendError> {
    let process = unsafe { GetCurrentProcess() };
    resolve_symbols_with_handle(
        process,
        path,
        module_base,
        module_size,
        addresses,
        search_path,
    )
}

/// 弱加载：只有缓存或离线包中已经存在对应 PDB 时才解析内核模块符号，绝不触发下载。
pub fn resolve_kernel_symbols_from_cache(
    path: &str,
    module_base: u64,
    module_size: u64,
    addresses: &[u64],
    cache_dir: &str,
) -> Result<Option<Vec<(u64, Option<String>)>>, BackendError> {
    let Some(destination) = cached_pdb_for_module(path, cache_dir) else {
        return Ok(None);
    };
    let search_dir = destination
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default();
    resolve_kernel_symbols_with_path(path, module_base, module_size, addresses, Some(&search_dir))
        .map(Some)
}

/// 优先使用缓存或离线包 PDB，缓存缺失时下载后解析内核模块符号。
pub fn resolve_kernel_symbols_with_cache(
    path: &str,
    module_base: u64,
    module_size: u64,
    addresses: &[u64],
    cache_dir: &str,
    symbol_repo: usize,
) -> Result<Vec<(u64, Option<String>)>, BackendError> {
    let pdb_path = match cached_pdb_for_module(path, cache_dir) {
        Some(path) => path,
        None => ensure_pdb_cached(path, cache_dir, symbol_repo)?,
    };
    let search_dir = pdb_path
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .unwrap_or_default();
    resolve_kernel_symbols_with_path(path, module_base, module_size, addresses, Some(&search_dir))
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SYMBOL_DOWNLOAD_BYTES, checked_download_total, commit_downloaded_pdb, pdb_hash_path,
        valid_cached_pdb, valid_pdb_key, valid_pdb_name, validate_symbol_url,
    };
    use std::io::Write as _;

    fn valid_pdb_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 56 + 512];
        let header = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
        bytes[..header.len()].copy_from_slice(header);
        bytes[32..36].copy_from_slice(&512u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&1u32.to_le_bytes());
        bytes
    }

    #[test]
    fn invalid_download_keeps_previous_symbol_cache() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("module.pdb");
        std::fs::write(&destination, b"old-cache").unwrap();
        let mut temp = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(b"not-a-pdb").unwrap();
        assert!(commit_downloaded_pdb(temp, &destination).is_err());
        assert_eq!(std::fs::read(&destination).unwrap(), b"old-cache");
    }

    #[test]
    #[ignore = "requires OSV_TEST_KERNEL_SYMBOL_MODULE, OSV_TEST_KERNEL_SYMBOL_CACHE and OSV_TEST_KERNEL_SYMBOL_PDB"]
    fn resolve_kernel_symbol_from_cached_public_pdb() {
        let Some(module) = std::env::var_os("OSV_TEST_KERNEL_SYMBOL_MODULE") else {
            return;
        };
        let Some(cache) = std::env::var_os("OSV_TEST_KERNEL_SYMBOL_CACHE") else {
            return;
        };
        let Some(pdb_path) = std::env::var_os("OSV_TEST_KERNEL_SYMBOL_PDB") else {
            return;
        };
        use pdb::FallibleIterator;
        let module = std::path::PathBuf::from(module);
        let cache = cache.to_string_lossy().into_owned();
        let mut pdb =
            pdb::PDB::open(std::fs::File::open(pdb_path).expect("open pdb")).expect("pdb");
        let address_map = pdb.address_map().expect("address map");
        let symbols = pdb.global_symbols().expect("symbols");
        let (name, rva) = symbols
            .iter()
            .filter_map(|symbol| {
                let symbol = symbol.parse()?;
                let pdb::SymbolData::Public(public) = symbol else {
                    return Ok(None);
                };
                let name = public.name.to_string();
                if name != "NtCreateFile" {
                    return Ok(None);
                }
                Ok(public.offset.to_rva(&address_map).map(|rva| (name, rva.0)))
            })
            .next()
            .expect("symbol iteration")
            .expect("NtCreateFile public symbol");
        let base = 0xFFFF_F800_0000_0000u64;
        let module_size = std::fs::metadata(&module).expect("module metadata").len();
        let results = super::resolve_kernel_symbols_from_cache(
            &module.to_string_lossy(),
            base,
            module_size,
            &[base + rva as u64],
            &cache,
        )
        .expect("resolve")
        .expect("cached pdb");
        eprintln!("resolved {name} at rva {rva:#x}: {results:?}");
        assert!(
            results[0]
                .1
                .as_deref()
                .is_some_and(|label| label.contains(name.as_ref()))
        );
    }

    #[test]
    fn valid_download_replaces_cache_and_hash() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("module.pdb");
        std::fs::write(&destination, b"old-cache").unwrap();
        let mut temp = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(&valid_pdb_bytes()).unwrap();
        commit_downloaded_pdb(temp, &destination).unwrap();
        assert_eq!(std::fs::read(&destination).unwrap(), valid_pdb_bytes());
        assert!(pdb_hash_path(&destination).is_file());
        assert!(valid_cached_pdb(&destination));
    }

    #[test]
    fn pdb_names_and_keys_reject_traversal_reserved_and_separators() {
        assert!(valid_pdb_name("ntkrnlmp.pdb"));
        assert!(valid_pdb_name("win32kfull.pdb"));
        for name in [
            "",
            ".",
            "..",
            "../evil.pdb",
            "a/b.pdb",
            "a\\b.pdb",
            "c:evil.pdb",
            "ntkrnlmp.pdb.",
            "CON.pdb",
            "con",
            "PRN.pdb",
            "AUX.pdb",
            "NUL.pdb",
            "COM1.pdb",
            "com9",
            "LPT1.pdb",
            "lpt9.pdb",
        ] {
            assert!(!valid_pdb_name(name), "expected invalid PDB name: {name:?}");
        }
        assert!(valid_pdb_key("72C69E726C648BC18257AF38FA78A2F21"));
        assert!(!valid_pdb_key(""));
        assert!(!valid_pdb_key("not-hex"));
        assert!(!valid_pdb_key("A/B"));
    }

    #[test]
    fn symbol_download_requires_http_or_https_and_enforces_size_limit() {
        assert!(validate_symbol_url("https://msdl.microsoft.com/download/symbols/x.pdb").is_ok());
        assert!(validate_symbol_url("https://example.test/pdb").is_ok());
        assert!(validate_symbol_url("http://msdl.blackint3.com:88/download/symbols").is_ok());
        assert!(validate_symbol_url("file:///C:/pdb").is_err());
        assert!(validate_symbol_url("").is_err());
        assert_eq!(
            checked_download_total(MAX_SYMBOL_DOWNLOAD_BYTES - 1, 1).unwrap(),
            MAX_SYMBOL_DOWNLOAD_BYTES
        );
        assert!(checked_download_total(MAX_SYMBOL_DOWNLOAD_BYTES, 1).is_err());
        assert!(checked_download_total(u64::MAX, 1).is_err());
    }

    #[test]
    fn cached_pdb_hash_is_invalidated_when_file_metadata_changes() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join("module.pdb");
        let mut temp = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        temp.write_all(&valid_pdb_bytes()).unwrap();
        commit_downloaded_pdb(temp, &destination).unwrap();
        assert!(valid_cached_pdb(&destination));
        let first = super::cached_file_sha256(&destination).unwrap();
        let mut changed = valid_pdb_bytes();
        changed.push(0);
        std::fs::write(&destination, &changed).unwrap();
        let second = super::cached_file_sha256(&destination).unwrap();
        assert_ne!(first, second);
        assert!(!valid_cached_pdb(&destination));
    }
}
