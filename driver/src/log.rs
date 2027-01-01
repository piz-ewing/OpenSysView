use crate::util::WideBuf;
use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::fmt::{self, Write};
use core::mem::MaybeUninit;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use wdk_sys::ntddk::{ExAcquireResourceExclusiveLite, ExDeleteResourceLite, ExInitializeResourceLite, ExReleaseResourceLite, ZwClose, ZwCreateFile, ZwWriteFile};
use wdk_sys::{ERESOURCE, HANDLE, IO_STATUS_BLOCK, NTSTATUS};

const LOG_PATHS: [&str; 2] = [
    "\\SystemRoot\\System32\\LogFiles\\OpenSysView-driver.log",
    "\\SystemRoot\\System32\\drivers\\OpenSysView-driver.log",
];
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

struct LogResource(UnsafeCell<MaybeUninit<ERESOURCE>>);

unsafe impl Sync for LogResource {}

static LOG_RESOURCE: LogResource = LogResource(UnsafeCell::new(MaybeUninit::uninit()));
static LOG_READY: AtomicBool = AtomicBool::new(false);
static LOG_INITIALIZED: AtomicBool = AtomicBool::new(false);
static ACTIVE_WRITERS: AtomicU32 = AtomicU32::new(0);
static LOG_PATH_INDEX: AtomicU32 = AtomicU32::new(0);
static LOG_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static LOG_BYTES_WRITTEN: AtomicU64 = AtomicU64::new(0);
const MAX_LOG_BYTES_PER_LOAD: u64 = 4 * 1024 * 1024;

extern "system" {
    fn KeDelayExecutionThread(wait_mode: i8, alertable: u8, interval: *const i64) -> NTSTATUS;
}

#[derive(Clone, Copy)]
pub enum Level {
    Error,
    Warn,
    Info,
}

const LOG_INFO_ENABLED: bool = false;

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERR",
            Self::Warn => "WRN",
            Self::Info => "INF",
        }
    }
}

fn resource_ptr() -> *mut ERESOURCE {
    unsafe { (*LOG_RESOURCE.0.get()).as_mut_ptr() }
}

struct LogGuard(*mut ERESOURCE);

impl Drop for LogGuard {
    fn drop(&mut self) {
        unsafe {
            ExReleaseResourceLite(self.0);
        }
    }
}

impl LogGuard {
    unsafe fn acquire() -> Self {
        let resource = resource_ptr();
        unsafe {
            ExAcquireResourceExclusiveLite(resource, 1);
        }
        Self(resource)
    }
}

pub fn init() {
    let status = unsafe { ExInitializeResourceLite(resource_ptr()) };
    if crate::util::nt_success(status) {
        LOG_INITIALIZED.store(true, Ordering::Release);
        LOG_READY.store(true, Ordering::Release);
    }
}

pub fn shutdown() {
    if !LOG_INITIALIZED.load(Ordering::Acquire) {
        LOG_READY.store(false, Ordering::Release);
        return;
    }
    write(Level::Info, format_args!("logger shutdown"));
    LOG_READY.store(false, Ordering::SeqCst);
    while ACTIVE_WRITERS.load(Ordering::SeqCst) != 0 {
        let interval: i64 = -10_000;
        unsafe {
            KeDelayExecutionThread(0, 0, &interval);
        }
    }
    if LOG_INITIALIZED.swap(false, Ordering::AcqRel) {
        unsafe {
            let _ = ExDeleteResourceLite(resource_ptr());
        }
    }
}

struct LineBuf {
    buf: [u8; 1024],
    len: usize,
    truncated: bool,
}

impl LineBuf {
    fn new() -> Self {
        Self {
            buf: [0; 1024],
            len: 0,
            truncated: false,
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn finish_line(&mut self) {
        if self.truncated && self.len + 3 <= self.buf.len() {
            self.buf[self.len] = b'.';
            self.buf[self.len + 1] = b'.';
            self.buf[self.len + 2] = b'.';
            self.len += 3;
        }
        if self.len + 2 <= self.buf.len() {
            self.buf[self.len] = b'\r';
            self.buf[self.len + 1] = b'\n';
            self.len += 2;
        }
    }
}

impl Write for LineBuf {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        let bytes = value.as_bytes();
        let available = self.buf.len().saturating_sub(self.len);
        let count = bytes.len().min(available);
        if count > 0 {
            self.buf[self.len..self.len + count].copy_from_slice(&bytes[..count]);
            self.len += count;
        }
        if count < bytes.len() {
            self.truncated = true;
        }
        Ok(())
    }
}

pub fn write(level: Level, args: fmt::Arguments<'_>) {
    if !crate::util::at_passive() {
        return;
    }
    if matches!(level, Level::Info) && !LOG_INFO_ENABLED {
        return;
    }
    ACTIVE_WRITERS.fetch_add(1, Ordering::SeqCst);
    if !LOG_READY.load(Ordering::SeqCst) {
        ACTIVE_WRITERS.fetch_sub(1, Ordering::SeqCst);
        return;
    }

    {
        let _guard = unsafe { LogGuard::acquire() };
        if LOG_READY.load(Ordering::SeqCst) {
            let sequence = LOG_SEQUENCE.fetch_add(1, Ordering::Relaxed) + 1;
            let mut line = LineBuf::new();
            let _ = core::fmt::write(
                &mut line,
                format_args!(
                    "[OpenSysView][{}][seq={} tid={}] ",
                    level.as_str(),
                    sequence,
                    crate::util::current_tid()
                ),
            );
            let _ = core::fmt::write(&mut line, args);
            line.finish_line();
            write_line(line.as_slice());
        }
    }
    ACTIVE_WRITERS.fetch_sub(1, Ordering::SeqCst);
}

unsafe fn try_append(path: &str, data: &[u8]) -> bool {
    let Some(path_buf) = WideBuf::<128>::from_str(path) else {
        return false;
    };
    let mut name = path_buf.as_unicode();
    let mut attributes = crate::util::object_attributes(
        &mut name as *mut _,
        wdk_sys::OBJ_KERNEL_HANDLE | wdk_sys::OBJ_CASE_INSENSITIVE,
        null_mut(),
    );

    let mut handle: HANDLE = null_mut();
    let mut iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
    let status: NTSTATUS = unsafe {
        ZwCreateFile(
            &mut handle,
            wdk_sys::FILE_APPEND_DATA | wdk_sys::SYNCHRONIZE,
            &mut attributes,
            &mut iosb,
            null_mut(),
            wdk_sys::FILE_ATTRIBUTE_NORMAL,
            wdk_sys::FILE_SHARE_READ | wdk_sys::FILE_SHARE_WRITE | wdk_sys::FILE_SHARE_DELETE,
            wdk_sys::FILE_OPEN_IF | FILE_OPEN_REPARSE_POINT,
            wdk_sys::FILE_SYNCHRONOUS_IO_NONALERT | wdk_sys::FILE_NON_DIRECTORY_FILE,
            null_mut(),
            0,
        )
    };
    if !crate::util::nt_success(status) {
        return false;
    }

    let mut write_iosb: IO_STATUS_BLOCK = unsafe { core::mem::zeroed() };
    let write_status = unsafe {
        ZwWriteFile(
            handle,
            null_mut(),
            None,
            null_mut(),
            &mut write_iosb,
            data.as_ptr() as *mut c_void,
            data.len() as u32,
            null_mut(),
            null_mut(),
        )
    };
    let _ = unsafe { ZwClose(handle) };
    crate::util::nt_success(write_status)
}

fn write_line(data: &[u8]) {
    if LOG_BYTES_WRITTEN
        .load(Ordering::Relaxed)
        .saturating_add(data.len() as u64)
        > MAX_LOG_BYTES_PER_LOAD
    {
        return;
    }
    let start = LOG_PATH_INDEX.load(Ordering::Relaxed) as usize % LOG_PATHS.len();
    for offset in 0..LOG_PATHS.len() {
        let index = (start + offset) % LOG_PATHS.len();
        if unsafe { try_append(LOG_PATHS[index], data) } {
            LOG_BYTES_WRITTEN.fetch_add(data.len() as u64, Ordering::Relaxed);
            if index != start {
                LOG_PATH_INDEX.store(index as u32, Ordering::Relaxed);
            }
            return;
        }
    }
}

macro_rules! klog_error {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::Level::Error, format_args!($($arg)*))
    };
}

macro_rules! klog_warn {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::Level::Warn, format_args!($($arg)*))
    };
}

macro_rules! klog_info {
    ($($arg:tt)*) => {
        $crate::log::write($crate::log::Level::Info, format_args!($($arg)*))
    };
}
