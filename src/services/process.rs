use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::application::error::AppError;
use crate::domain::process::ProcessNode;
use crate::windows::process::process::{Collector, EndpointTrafficDelta, ProcessTrafficDelta};

pub struct ProcessSnapshot {
    pub cpu: Option<f64>,
    pub memory: Option<f64>,
    pub upload: Option<f64>,
    pub download: Option<f64>,
    pub process_traffic: Vec<ProcessTrafficDelta>,
    pub endpoint_traffic: Vec<EndpointTrafficDelta>,
    pub processes: Vec<ProcessNode>,
    pub count: usize,
}

enum ServiceCommand {
    Refresh,
    Reschedule,
}

const PAUSED: u64 = u64::MAX;

fn millis(interval: Duration) -> u64 {
    interval.as_millis().clamp(1, u64::MAX as u128 - 1) as u64
}

/// 后台进程/系统指标采集服务。线程只负责采集并通过 `wake` 通知 UI，
/// 数据以快照形式交给 app 层消费，不依赖任何 UI 框架。
pub struct ProcessService {
    tx: Option<Sender<ServiceCommand>>,
    latest: Arc<Mutex<Option<Result<(Option<u64>, ProcessSnapshot), (Option<u64>, AppError)>>>>,
    pending_correlation: Arc<Mutex<Option<u64>>>,
    interval_ms: Arc<AtomicU64>,
    brute_pid: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ProcessService {
    pub fn start(
        wake: impl Fn() + Send + Sync + 'static,
        interval: Option<Duration>,
        brute_pid: bool,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<ServiceCommand>();
        let latest: Arc<
            Mutex<Option<Result<(Option<u64>, ProcessSnapshot), (Option<u64>, AppError)>>>,
        > = Arc::new(Mutex::new(None));
        let pending_correlation: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
        let interval_ms = Arc::new(AtomicU64::new(interval.map(millis).unwrap_or(PAUSED)));
        let brute_pid = Arc::new(AtomicBool::new(brute_pid));
        let output = latest.clone();
        let shared_correlation = pending_correlation.clone();
        let shared_interval = interval_ms.clone();
        let shared_brute = brute_pid.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let shared_stop = stop.clone();
        let thread = thread::spawn(move || {
            let mut collector = Collector::default();
            loop {
                let cycle = Instant::now();
                let raw = collector
                    .collect_with_cancel(shared_brute.load(Ordering::Relaxed), shared_stop.as_ref())
                    .map(|sample| ProcessSnapshot {
                        cpu: sample.cpu,
                        memory: sample.memory,
                        upload: sample.upload,
                        download: sample.download,
                        process_traffic: sample.process_traffic,
                        endpoint_traffic: sample.endpoint_traffic,
                        processes: sample.processes,
                        count: sample.count,
                    })
                    .map_err(|error| AppError::io("collect process snapshot", error));
                let correlation_id = shared_correlation
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .take();
                let sample = raw
                    .map_err(|error| (correlation_id, error))
                    .map(|snapshot| (correlation_id, snapshot));
                if let Err((_, error)) = &sample {
                    log::warn!("System sampling failed: {error}");
                }
                *output.lock().unwrap() = Some(sample);
                wake();
                loop {
                    let ms = shared_interval.load(Ordering::Relaxed);
                    if ms == PAUSED {
                        match rx.recv() {
                            Ok(ServiceCommand::Refresh) => break,
                            Ok(ServiceCommand::Reschedule) => continue,
                            Err(_) => return,
                        }
                    }
                    let remaining = Duration::from_millis(ms).saturating_sub(cycle.elapsed());
                    if remaining.is_zero() {
                        break;
                    }
                    match rx.recv_timeout(remaining) {
                        Ok(ServiceCommand::Refresh) => break,
                        Ok(ServiceCommand::Reschedule) => continue,
                        Err(mpsc::RecvTimeoutError::Timeout) => break,
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                    }
                }
            }
        });
        Self {
            tx: Some(tx),
            latest,
            pending_correlation,
            interval_ms,
            brute_pid,
            stop,
            thread: Some(thread),
        }
    }

    pub fn interval(&self) -> Option<Duration> {
        let ms = self.interval_ms.load(Ordering::Relaxed);
        if ms == PAUSED {
            None
        } else {
            Some(Duration::from_millis(ms))
        }
    }

    pub fn set_interval(&self, interval: Option<Duration>) {
        let ms = interval.map(millis).unwrap_or(PAUSED);
        if self.interval_ms.swap(ms, Ordering::Relaxed) != ms {
            if let Some(tx) = &self.tx {
                let _ = tx.send(ServiceCommand::Reschedule);
            }
        }
    }

    pub fn set_brute_pid(&self, brute: bool) {
        if self.brute_pid.swap(brute, Ordering::Relaxed) != brute {
            self.refresh();
        }
    }

    pub fn refresh(&self) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(ServiceCommand::Refresh);
        }
    }

    pub fn refresh_with_correlation(&self, correlation_id: u64) {
        *self
            .pending_correlation
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(correlation_id);
        self.refresh();
    }

    pub fn take(&self) -> Option<Result<(Option<u64>, ProcessSnapshot), (Option<u64>, AppError)>> {
        self.latest.lock().unwrap().take()
    }
}

impl Drop for ProcessService {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.tx.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
