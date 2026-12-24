//! 进程/驱动/内核模块的符号缓存与 PDB 下载、解析。

use super::*;
use crate::application::error::BackendError;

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
    if pdb_name.is_empty() {
        return Err(BackendError::invalid_request("pdb_name"));
    }
    let signature = &debug.signature;
    let data1 = u32::from_le_bytes([signature[0], signature[1], signature[2], signature[3]]);
    let data2 = u16::from_le_bytes([signature[4], signature[5]]);
    let data3 = u16::from_le_bytes([signature[6], signature[7]]);
    let key = format!(
        "{data1:08X}{data2:04X}{data3:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:X}",
        signature[8],
        signature[9],
        signature[10],
        signature[11],
        signature[12],
        signature[13],
        signature[14],
        signature[15],
        debug.age
    );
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

fn download_file(
    url: &str,
    destination: &std::path::Path,
) -> Result<tempfile::NamedTempFile, BackendError> {
    use std::io::Write as _;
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
    let mut first = Vec::new();
    let mut total = 0usize;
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
            writer
                .write_all(chunk)
                .map_err(|error| BackendError::io("write symbol temp file", error))?;
            total += chunk.len();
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

fn valid_pdb_file(path: &std::path::Path) -> bool {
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
    file_sha256(path).is_ok_and(|actual| actual.eq_ignore_ascii_case(expected))
}

fn pdb_cache_destination(
    module_path: &str,
    cache_dir: &str,
) -> Result<(String, String, std::path::PathBuf), BackendError> {
    let (pdb_name, key) = pdb70_record(module_path)?;
    let root = symbol_cache_root(cache_dir);
    let directory = root.join(&pdb_name).join(&key);
    let destination = directory.join(&pdb_name);
    Ok((pdb_name, key, destination))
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
    let encoded_name = url_encode_segment(pdb_name);
    let encoded_key = url_encode_segment(key);
    let mut last_error = BackendError::other("no symbol server configured");
    for server in &servers {
        let url = format!("{server}/{encoded_name}/{encoded_key}/{encoded_name}");
        log::debug!("开始下载符号文件");
        match download_file(&url, destination) {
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
        let mut storage = vec![0u8; size_of::<SYMBOL_INFOW>() + 1024 * 2];
        let symbol = storage.as_mut_ptr().cast::<SYMBOL_INFOW>();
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

/// 弱加载：只有缓存中已经存在对应 PDB 时才解析内核模块符号，绝不触发下载。
pub fn resolve_kernel_symbols_from_cache(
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
    resolve_kernel_symbols_with_path(path, module_base, module_size, addresses, Some(&search_dir))
        .map(Some)
}

/// 优先使用缓存 PDB，缓存缺失时下载后解析内核模块符号。
pub fn resolve_kernel_symbols_with_cache(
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
    resolve_kernel_symbols_with_path(path, module_base, module_size, addresses, Some(&search_dir))
}

#[cfg(test)]
mod tests {
    use super::{commit_downloaded_pdb, pdb_hash_path, valid_cached_pdb};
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
}
