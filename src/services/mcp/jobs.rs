//! MCP 异步任务表：状态、取消、TTL 与等待。

use std::collections::HashMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use crate::application::mcp::error::ToolError;
use crate::services::background::CancelToken;

pub const MAX_JOBS: usize = 128;
pub const JOB_TTL: Duration = Duration::from_secs(10 * 60);
pub const MAX_WAIT_MS: u64 = 30_000;
/// Single completed job result budget. Larger results are rejected before being cached.
pub const MAX_JOB_RESULT_BYTES: usize = 2 * 1024 * 1024;
/// Total budget for retained completed job results.
pub const MAX_CACHED_JOB_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug)]
pub enum JobState {
    Running,
    Completed(Value),
    Failed(ToolError),
    Cancelled,
}

pub struct JobSlot {
    pub id: String,
    pub tool: String,
    pub finished_at: Mutex<Option<Instant>>,
    pub result_bytes: std::sync::atomic::AtomicUsize,
    pub cancel: CancelToken,
    pub state: Mutex<JobState>,
    pub notify: Notify,
}

impl JobSlot {
    fn snapshot(&self) -> Value {
        let state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        match &*state {
            JobState::Running => json!({
                "jobId": self.id,
                "tool": self.tool,
                "status": "running",
            }),
            JobState::Completed(value) => json!({
                "jobId": self.id,
                "tool": self.tool,
                "status": "completed",
                "result": value,
            }),
            JobState::Failed(error) => json!({
                "jobId": self.id,
                "tool": self.tool,
                "status": "failed",
                "error": {"code": error.code, "message": error.message},
            }),
            JobState::Cancelled => json!({
                "jobId": self.id,
                "tool": self.tool,
                "status": "cancelled",
            }),
        }
    }

    fn status_value(&self) -> Value {
        let status = match &*self.state.lock().unwrap_or_else(|error| error.into_inner()) {
            JobState::Running => "running",
            JobState::Completed(_) => "completed",
            JobState::Failed(_) => "failed",
            JobState::Cancelled => "cancelled",
        };
        json!({
            "jobId": self.id,
            "tool": self.tool,
            "status": status,
        })
    }

    fn is_running(&self) -> bool {
        matches!(
            &*self.state.lock().unwrap_or_else(|error| error.into_inner()),
            JobState::Running
        )
    }
}

/// Completed jobs expire JOB_TTL after they finish; running jobs are never TTL-expired.
fn job_expired(slot: &JobSlot, now: Instant) -> bool {
    if slot.is_running() {
        return false;
    }
    let finished = *slot
        .finished_at
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    finished.is_some_and(|at| {
        now.checked_duration_since(at)
            .is_some_and(|age| age >= JOB_TTL)
    })
}

#[derive(Default)]
pub struct McpJobs {
    jobs: Mutex<HashMap<String, Arc<JobSlot>>>,
    next_id: AtomicU64,
    cached_bytes: Mutex<usize>,
}

struct CountingWriter(usize);

impl Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl McpJobs {
    pub fn new() -> Self {
        Self::default()
    }

    fn cleanup_locked(&self, map: &mut HashMap<String, Arc<JobSlot>>, now: Instant) {
        let mut cached = self
            .cached_bytes
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        map.retain(|_, slot| {
            if job_expired(slot, now) {
                let bytes = slot.result_bytes.load(Ordering::Relaxed);
                *cached = cached.saturating_sub(bytes);
                false
            } else {
                true
            }
        });
    }

    pub fn register_job(
        &self,
        tool: &'static str,
        cancel: CancelToken,
    ) -> Result<Arc<JobSlot>, ToolError> {
        let mut map = self.jobs.lock().unwrap_or_else(|error| error.into_inner());
        self.cleanup_locked(&mut map, Instant::now());
        if map.len() >= MAX_JOBS {
            return Err(ToolError::busy(format!(
                "too many pending MCP jobs (max {MAX_JOBS})"
            )));
        }
        let sequence = self.next_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("job-{sequence}");
        let slot = Arc::new(JobSlot {
            id: id.clone(),
            tool: tool.to_owned(),
            finished_at: Mutex::new(None),
            result_bytes: std::sync::atomic::AtomicUsize::new(0),
            cancel,
            state: Mutex::new(JobState::Running),
            notify: Notify::new(),
        });
        map.insert(id, slot.clone());
        Ok(slot)
    }

    pub fn finish(&self, slot: &Arc<JobSlot>, result: Result<Value, ToolError>) {
        let cancelled = slot.cancel.is_cancelled();
        let mut retained_bytes = 0usize;
        let new_state = match result {
            Ok(value) => {
                let mut counter = CountingWriter(0);
                let size = match serde_json::to_writer(&mut counter, &value) {
                    Ok(()) => counter.0,
                    Err(_) => usize::MAX,
                };
                if size > MAX_JOB_RESULT_BYTES {
                    JobState::Failed(ToolError::new(
                        "response_too_large",
                        format!(
                            "job result size {size} exceeds per-job limit {MAX_JOB_RESULT_BYTES}"
                        ),
                    ))
                } else {
                    let mut cached = self
                        .cached_bytes
                        .lock()
                        .unwrap_or_else(|error| error.into_inner());
                    if cached.saturating_add(size) > MAX_CACHED_JOB_BYTES {
                        JobState::Failed(ToolError::new(
                            "response_too_large",
                            format!("job result cache budget {MAX_CACHED_JOB_BYTES} exceeded"),
                        ))
                    } else {
                        *cached += size;
                        retained_bytes = size;
                        JobState::Completed(value)
                    }
                }
            }
            Err(error) if error.code == "cancelled" || cancelled => JobState::Cancelled,
            Err(error) => JobState::Failed(error),
        };
        {
            let mut state = slot.state.lock().unwrap_or_else(|error| error.into_inner());
            *state = new_state;
        }
        slot.result_bytes.store(retained_bytes, Ordering::Relaxed);
        *slot
            .finished_at
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = Some(Instant::now());
        slot.notify.notify_waiters();
    }

    pub fn cancel(&self, id: &str) -> Result<Value, ToolError> {
        let map = self.jobs.lock().unwrap_or_else(|error| error.into_inner());
        let slot = map
            .get(id)
            .ok_or_else(|| ToolError::new("job_not_found", format!("job not found: {id}")))?;
        slot.cancel.cancel();
        slot.notify.notify_waiters();
        let status = slot
            .status_value()
            .get("status")
            .cloned()
            .unwrap_or(Value::Null);
        Ok(json!({
            "jobId": id,
            "cancel_requested": true,
            "status": status,
        }))
    }

    pub fn cancel_all(&self) {
        let map = self.jobs.lock().unwrap_or_else(|error| error.into_inner());
        for slot in map.values() {
            slot.cancel.cancel();
            slot.notify.notify_waiters();
        }
    }

    pub async fn wait_status(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        ct: &CancellationToken,
    ) -> Result<Value, ToolError> {
        let slot = {
            let map = self.jobs.lock().unwrap_or_else(|error| error.into_inner());
            map.get(id).cloned()
        }
        .ok_or_else(|| ToolError::new("job_not_found", format!("job not found: {id}")))?;
        let wait = Duration::from_millis(wait_ms.unwrap_or(0).min(MAX_WAIT_MS));
        let deadline = Instant::now() + wait;
        loop {
            if !slot.is_running() || wait.is_zero() || Instant::now() >= deadline {
                return Ok(slot.snapshot());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            let notified = slot.notify.notified();
            tokio::pin!(notified);
            // Register the waiter before the second state check so a finish
            // between the two checks cannot be lost to `notify_waiters()`.
            notified.as_mut().enable();
            if !slot.is_running() {
                return Ok(slot.snapshot());
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(remaining) => {
                    return Ok(slot.snapshot());
                }
                _ = ct.cancelled() => {
                    return Err(ToolError::cancelled("cancelled while waiting for job"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot_with(finished_at: Option<Instant>, state: JobState, bytes: usize) -> Arc<JobSlot> {
        Arc::new(JobSlot {
            id: "job-test".into(),
            tool: "test".into(),
            finished_at: Mutex::new(finished_at),
            result_bytes: std::sync::atomic::AtomicUsize::new(bytes),
            cancel: CancelToken::new(),
            state: Mutex::new(state),
            notify: Notify::new(),
        })
    }

    #[test]
    fn ttl_counts_from_finish_and_keeps_running_jobs() {
        let now = Instant::now();
        let old_finish = now - JOB_TTL - Duration::from_secs(1);
        let expired = slot_with(
            Some(old_finish),
            JobState::Completed(json!({"ok": true})),
            11,
        );
        let running = slot_with(None, JobState::Running, 0);
        let fresh = slot_with(Some(now), JobState::Completed(json!({"ok": true})), 11);
        assert!(job_expired(&expired, now));
        assert!(!job_expired(&running, now));
        assert!(!job_expired(&fresh, now));
    }

    #[test]
    fn oversized_and_over_budget_results_are_not_retained() {
        let jobs = McpJobs::new();
        let slot = jobs
            .register_job("test", CancelToken::new())
            .expect("register job");
        let oversized = json!({"data": "x".repeat(MAX_JOB_RESULT_BYTES + 1)});
        jobs.finish(&slot, Ok(oversized));
        {
            let state = slot.state.lock().unwrap();
            match &*state {
                JobState::Failed(error) => assert_eq!(error.code, "response_too_large"),
                _ => panic!("oversized result should fail"),
            }
        }
        assert_eq!(slot.result_bytes.load(Ordering::Relaxed), 0);

        // Simulate an already-full result cache; a small result must be rejected as well.
        *jobs
            .cached_bytes
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = MAX_CACHED_JOB_BYTES;
        let slot2 = jobs
            .register_job("test", CancelToken::new())
            .expect("register job 2");
        jobs.finish(&slot2, Ok(json!({"small": true})));
        {
            let state = slot2.state.lock().unwrap();
            match &*state {
                JobState::Failed(error) => assert_eq!(error.code, "response_too_large"),
                _ => panic!("over-budget result should fail"),
            }
        }
    }
    #[test]
    fn cancel_status_does_not_include_completed_result() {
        let jobs = McpJobs::new();
        let slot = jobs
            .register_job("test", CancelToken::new())
            .expect("register job");
        jobs.finish(&slot, Ok(json!({"rows": [1, 2, 3]})));
        let response = jobs.cancel(&slot.id).expect("cancel");
        assert_eq!(response["status"], "completed");
        assert!(response.get("result").is_none());
    }
}
