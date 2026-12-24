use std::panic;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread;

use crate::application::error::{AppError, BackendError, BackgroundError};
use crate::domain::scanner::{self, Report, ScanTable};

enum Request {
    Scan { generation: u64, target: String },
    Strings { generation: u64, target: String },
}

enum Response {
    Scan(u64, Result<Report, AppError>),
    Strings(u64, Result<ScanTable, AppError>),
}

struct Worker {
    sender: SyncSender<Request>,
    receiver: Receiver<Response>,
    current: Arc<AtomicU64>,
    current_strings: Arc<AtomicU64>,
}

/// 后台文件扫描服务：负责线程管理、取消旧请求和结果回收，不依赖 UI 框架。
pub struct ScannerService {
    generation: u64,
    strings_generation: u64,
    pending_scan: Option<Request>,
    pending_strings: Option<Request>,
    scan_result: Option<Result<Report, AppError>>,
    strings_result: Option<Result<ScanTable, AppError>>,
    worker: Option<Worker>,
    pub loading: bool,
    pub strings_loading: bool,
}

impl Default for ScannerService {
    fn default() -> Self {
        Self {
            generation: 0,
            strings_generation: 0,
            pending_scan: None,
            pending_strings: None,
            scan_result: None,
            strings_result: None,
            worker: None,
            loading: false,
            strings_loading: false,
        }
    }
}

impl ScannerService {
    fn ensure_worker(&mut self, wake: impl Fn() + Send + Sync + 'static) {
        if self.worker.is_some() {
            return;
        }
        let (sender, request) = mpsc::sync_channel::<Request>(1);
        let (response, receiver) = mpsc::sync_channel::<Response>(1);
        let current = Arc::new(AtomicU64::new(0));
        let current_strings = Arc::new(AtomicU64::new(0));
        let worker_current = current.clone();
        let worker_strings = current_strings.clone();
        let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);
        thread::spawn(move || {
            while let Ok(request) = request.recv() {
                match request {
                    Request::Scan { generation, target } => {
                        if worker_current.load(Ordering::Relaxed) != generation {
                            continue;
                        }
                        log::info!("Scanning");
                        let result = panic::catch_unwind(|| {
                            scanner::scan(&target, generation, &worker_current)
                                .map_err(|error| AppError::Backend(BackendError::Parse(error)))
                        })
                        .unwrap_or_else(|payload| {
                            let message = payload
                                .downcast_ref::<&str>()
                                .map(|text| (*text).to_owned())
                                .or_else(|| payload.downcast_ref::<String>().cloned())
                                .unwrap_or_else(|| "non-string panic payload".to_owned());
                            log::error!("扫描后台任务 panic: {message}");
                            Err(AppError::Background(BackgroundError::Panicked))
                        });
                        if worker_current.load(Ordering::Relaxed) == generation {
                            let _ = response.send(Response::Scan(generation, result));
                            wake();
                        }
                    }
                    Request::Strings { generation, target } => {
                        if worker_strings.load(Ordering::Relaxed) != generation {
                            continue;
                        }
                        log::info!("Collecting strings");
                        let result = panic::catch_unwind(|| {
                            scanner::collect_strings(&target, generation, &worker_strings)
                                .map_err(|error| AppError::Backend(BackendError::Parse(error)))
                        })
                        .unwrap_or_else(|payload| {
                            let message = payload
                                .downcast_ref::<&str>()
                                .map(|text| (*text).to_owned())
                                .or_else(|| payload.downcast_ref::<String>().cloned())
                                .unwrap_or_else(|| "non-string panic payload".to_owned());
                            log::error!("字符串收集后台任务 panic: {message}");
                            Err(AppError::Background(BackgroundError::Panicked))
                        });
                        if worker_strings.load(Ordering::Relaxed) == generation {
                            let _ = response.send(Response::Strings(generation, result));
                            wake();
                        }
                    }
                }
            }
        });
        self.worker = Some(Worker {
            sender,
            receiver,
            current,
            current_strings,
        });
    }

    fn pump(&mut self) {
        let Some(worker) = self.worker.as_ref() else {
            return;
        };
        if let Some(request) = self.pending_scan.take() {
            match worker.sender.try_send(request) {
                Ok(()) => {}
                Err(TrySendError::Full(request)) => self.pending_scan = Some(request),
                Err(TrySendError::Disconnected(_)) => {
                    self.loading = false;
                    self.scan_result =
                        Some(Err(AppError::Background(BackgroundError::Disconnected)));
                }
            }
        }
        if let Some(request) = self.pending_strings.take() {
            match worker.sender.try_send(request) {
                Ok(()) => {}
                Err(TrySendError::Full(request)) => self.pending_strings = Some(request),
                Err(TrySendError::Disconnected(_)) => {
                    self.strings_loading = false;
                    self.strings_result =
                        Some(Err(AppError::Background(BackgroundError::Disconnected)));
                }
            }
        }
        for response in worker.receiver.try_iter() {
            match response {
                Response::Scan(generation, result) => {
                    if generation == self.generation {
                        self.loading = false;
                        self.scan_result = Some(result);
                    }
                }
                Response::Strings(generation, result) => {
                    if generation == self.strings_generation {
                        self.strings_loading = false;
                        self.strings_result = Some(result);
                    }
                }
            }
        }
    }

    pub fn open(&mut self, target: String, wake: impl Fn() + Send + Sync + 'static) {
        self.ensure_worker(wake);
        self.generation = self.generation.wrapping_add(1);
        if let Some(worker) = &self.worker {
            worker.current.store(self.generation, Ordering::Relaxed);
            self.strings_generation = self.strings_generation.wrapping_add(1);
            worker
                .current_strings
                .store(self.strings_generation, Ordering::Relaxed);
        }
        self.pending_strings = None;
        self.strings_loading = false;
        self.strings_result = None;
        self.pending_scan = Some(Request::Scan {
            generation: self.generation,
            target,
        });
        self.loading = true;
        self.pump();
    }

    pub fn collect_strings(&mut self, target: String, wake: impl Fn() + Send + Sync + 'static) {
        self.ensure_worker(wake);
        self.strings_generation = self.strings_generation.wrapping_add(1);
        if let Some(worker) = &self.worker {
            worker
                .current_strings
                .store(self.strings_generation, Ordering::Relaxed);
        }
        self.pending_strings = Some(Request::Strings {
            generation: self.strings_generation,
            target,
        });
        self.strings_loading = true;
        self.pump();
    }

    pub fn poll(&mut self) -> Option<Result<Report, AppError>> {
        self.pump();
        self.scan_result.take()
    }

    pub fn poll_strings(&mut self) -> Option<Result<ScanTable, AppError>> {
        self.pump();
        self.strings_result.take()
    }

    pub fn is_strings_loading(&self) -> bool {
        self.strings_loading
    }
}

impl Drop for ScannerService {
    fn drop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.current.store(u64::MAX, Ordering::Relaxed);
            worker.current_strings.store(u64::MAX, Ordering::Relaxed);
        }
    }
}
