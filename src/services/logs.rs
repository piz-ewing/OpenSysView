//! 应用内日志缓冲区：接管 `log` 宏输出，供控制台/日志视图按游标增量读取。
//! 启用 `flexi_logger` 特性时同时写入按天滚动、保留 7 天的本地时间文件日志。
//! 控制台与文件日志使用各自独立的级别阈值，并支持运行期切换。
use log::{LevelFilter, Log, Metadata, Record};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use crate::windows::format_local_filetime;

const CAPACITY: usize = 5000;

static CONSOLE_LEVEL: AtomicU8 = AtomicU8::new(LevelFilter::Info as u8);
static FILE_LEVEL: AtomicU8 = AtomicU8::new(LevelFilter::Debug as u8);

fn filter_from_u8(value: u8) -> LevelFilter {
    match value {
        0 => LevelFilter::Off,
        1 => LevelFilter::Error,
        2 => LevelFilter::Warn,
        3 => LevelFilter::Info,
        4 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    }
}

fn current_console_level() -> LevelFilter {
    filter_from_u8(CONSOLE_LEVEL.load(Ordering::Relaxed))
}

#[cfg(feature = "flexi_logger")]
fn current_file_level() -> LevelFilter {
    filter_from_u8(FILE_LEVEL.load(Ordering::Relaxed))
}

fn level_allowed(level: log::Level, filter: LevelFilter) -> bool {
    level <= filter
}

/// 只输出应用自身日志，屏蔽第三方库（如 goblin 解析 PE 时的海量调试数据）。
fn is_app_target(target: &str) -> bool {
    target
        .split("::")
        .next()
        .is_some_and(|crate_name| crate_name.eq_ignore_ascii_case("opensysview"))
}

/// 将设置页中的日志级别索引转换为 `LevelFilter`。
/// 0 = Error, 1 = Warn, 2 = Info, 3 = Debug, 4 = Trace。
pub fn level_from_setting(index: usize) -> LevelFilter {
    match index {
        0 => LevelFilter::Error,
        1 => LevelFilter::Warn,
        2 => LevelFilter::Info,
        3 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    }
}

/// 设置控制台与文件日志的级别；若日志系统已初始化则立即生效。
pub fn set_levels(console: LevelFilter, file: LevelFilter) {
    CONSOLE_LEVEL.store(console as u8, Ordering::Relaxed);
    FILE_LEVEL.store(file as u8, Ordering::Relaxed);
    apply_current_levels();
}

fn apply_current_levels() {
    let console = current_console_level();
    #[cfg(feature = "flexi_logger")]
    {
        if let Some(handle) = file_logging::handle() {
            // 全局规格必须覆盖两个输出中更宽松的级别，再由各输出分别过滤。
            let union = std::cmp::max(console, current_file_level());
            handle.set_new_spec(file_logging::spec_for(union));
            return;
        }
    }
    log::set_max_level(console);
}

struct Entry {
    text: Arc<str>,
}

#[derive(Default)]
struct LogBuffer {
    next_seq: u64,
    entries: VecDeque<Entry>,
    dropped: u64,
}

static BUFFER: OnceLock<Mutex<LogBuffer>> = OnceLock::new();

/// 滚动日志所在目录：`%APPDATA%\OpenSysView\logs`。
pub fn directory() -> std::path::PathBuf {
    crate::services::config::config_path()
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("logs")
}

fn push_line(text: String) {
    let text: Arc<str> = text.into();
    let mut buffer = BUFFER
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if buffer.entries.len() == CAPACITY {
        buffer.entries.pop_front();
        buffer.dropped += 1;
    }
    buffer.next_seq += 1;
    buffer.entries.push_back(Entry { text });
}

struct MemoryLogger;

impl Log for MemoryLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        is_app_target(metadata.target()) && level_allowed(metadata.level(), current_console_level())
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let timestamp = format_local_filetime(crate::domain::time::system_time_to_filetime_ticks(
            SystemTime::now(),
        ));
        push_line(format!(
            "[{timestamp}] {:5} {}: {}",
            record.level(),
            record.target(),
            record.args()
        ));
    }

    fn flush(&self) {}
}

static MEMORY_LOGGER: MemoryLogger = MemoryLogger;

fn install_memory_logger() {
    if log::set_logger(&MEMORY_LOGGER).is_ok() {
        log::set_max_level(current_console_level());
    }
}

#[cfg(feature = "flexi_logger")]
mod file_logging {
    use super::{
        current_console_level, current_file_level, is_app_target, level_allowed, push_line,
    };
    use flexi_logger::writers::{FileLogWriter, LogWriter};
    use flexi_logger::{
        Age, Cleanup, Criterion, DeferredNow, FileSpec, FlexiLoggerError, FormatFunction,
        LogSpecification, Logger, LoggerHandle, Naming, Record,
    };
    use log::LevelFilter;
    use std::io;
    use std::sync::OnceLock;

    static HANDLE: OnceLock<LoggerHandle> = OnceLock::new();

    pub(super) fn handle() -> Option<&'static LoggerHandle> {
        HANDLE.get()
    }

    pub(super) fn spec_for(level: LevelFilter) -> LogSpecification {
        match level {
            LevelFilter::Off => LogSpecification::off(),
            LevelFilter::Error => LogSpecification::error(),
            LevelFilter::Warn => LogSpecification::warn(),
            LevelFilter::Info => LogSpecification::info(),
            LevelFilter::Debug => LogSpecification::debug(),
            LevelFilter::Trace => LogSpecification::trace(),
        }
    }

    fn format_line(
        write: &mut dyn io::Write,
        now: &mut DeferredNow,
        record: &Record,
    ) -> io::Result<()> {
        write!(
            write,
            "[{}] {:5} {}: {}",
            now.format("%Y-%m-%d %H:%M:%S"),
            record.level(),
            record.target(),
            record.args()
        )
    }

    /// 同时写入文件和控制台缓冲区，并各自按当前级别过滤。
    struct DualWriter {
        file: FileLogWriter,
        format: FormatFunction,
    }

    impl LogWriter for DualWriter {
        fn write(&self, now: &mut DeferredNow, record: &Record) -> io::Result<()> {
            if !is_app_target(record.target()) {
                return Ok(());
            }
            let level = record.level();
            if level_allowed(level, current_file_level()) {
                self.file.write(now, record)?;
            }
            if level_allowed(level, current_console_level()) {
                let mut bytes = Vec::new();
                (self.format)(&mut bytes, now, record)?;
                push_line(String::from_utf8_lossy(&bytes).into_owned());
            }
            Ok(())
        }

        fn flush(&self) -> io::Result<()> {
            self.file.flush()
        }

        fn max_log_level(&self) -> LevelFilter {
            std::cmp::max(current_console_level(), current_file_level())
        }

        fn format(&mut self, format: FormatFunction) {
            self.format = format;
        }

        fn shutdown(&self) {
            self.file.shutdown();
        }

        fn reopen_output(&self) -> Result<(), FlexiLoggerError> {
            self.file.reopen_output()
        }

        fn rotate(&self) -> Result<(), FlexiLoggerError> {
            self.file.rotate()
        }
    }

    pub fn init() -> Result<(), crate::application::error::BackendError> {
        let dir = super::directory();
        let file_spec = FileSpec::default()
            .directory(&dir)
            .basename("OpenSysView")
            .suffix("log")
            .suppress_timestamp();
        let file = FileLogWriter::builder(file_spec)
            .format(format_line)
            .rotate(
                Criterion::Age(Age::Day),
                Naming::Timestamps,
                Cleanup::KeepForDays(7),
            )
            .append()
            .use_windows_line_ending()
            // 文件输出由 DualWriter 按运行期阈值过滤。
            .max_level(LevelFilter::Trace)
            .try_build()
            .map_err(|error| crate::application::error::BackendError::other(error.to_string()))?;
        let union = std::cmp::max(current_console_level(), current_file_level());
        let handle = Logger::with(spec_for(union))
            .log_to_writer(Box::new(DualWriter {
                file,
                format: format_line,
            }))
            .format(format_line)
            .start()
            .map_err(|error| crate::application::error::BackendError::other(error.to_string()))?;
        let _ = HANDLE.set(handle);
        Ok(())
    }
}

pub fn init() {
    #[cfg(feature = "flexi_logger")]
    {
        if file_logging::init().is_err() {
            install_memory_logger();
        }
    }
    #[cfg(not(feature = "flexi_logger"))]
    {
        install_memory_logger();
    }
}

/// 读取 `cursor` 之后新增的日志行，并推进游标。
pub fn drain(cursor: &mut u64) -> Vec<String> {
    let buffer = BUFFER
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let len = buffer.entries.len();
    let base_seq = buffer.next_seq.saturating_sub(len as u64);
    let start = cursor.saturating_sub(base_seq).min(len as u64) as usize;
    let lines: Vec<String> = buffer
        .entries
        .range(start..)
        .map(|entry| entry.text.to_string())
        .collect();
    if buffer.next_seq > *cursor {
        *cursor = buffer.next_seq;
    }
    lines
}

/// 当前缓冲区内的全部日志行（用于完整日志视图）。
pub fn snapshot() -> Vec<String> {
    let buffer = BUFFER
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    buffer.entries.iter().map(|e| e.text.to_string()).collect()
}
