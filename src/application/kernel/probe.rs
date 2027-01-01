//! Background driver connection probe with failure backoff.
//!
//! UI entry points must never synchronously call `FilterConnectCommunicationPort`
//! on every user action. This coordinator runs connection probes on the shared
//! background worker and remembers the next allowed attempt.

use crate::application::error::KernelError;
use crate::services::background::{OneShot, OneShotPoll, Wake};
use crate::windows::kernel::driver_control::{self, DriverConnectionState};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

const INITIAL_BACKOFF: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(120);

struct ProbeState {
    job: Option<OneShot<Result<(), KernelError>>>,
    next_attempt: Option<Instant>,
    backoff: Duration,
}

static PROBE: LazyLock<Mutex<ProbeState>> = LazyLock::new(|| {
    Mutex::new(ProbeState {
        job: None,
        next_attempt: None,
        backoff: INITIAL_BACKOFF,
    })
});

pub(crate) struct ProbeResult {
    pub success: bool,
    pub state: DriverConnectionState,
    pub error: Option<String>,
}

fn lock_probe() -> std::sync::MutexGuard<'static, ProbeState> {
    PROBE.lock().unwrap_or_else(|error| error.into_inner())
}

/// Requests a background connection probe. Returns whether a new task was spawned.
pub(crate) fn request_background_probe(force: bool, wake: Option<Wake>) -> bool {
    let mut state = lock_probe();
    if state.job.is_some() {
        return false;
    }
    let now = Instant::now();
    if !force && state.next_attempt.is_some_and(|deadline| now < deadline) {
        return false;
    }
    if force {
        state.next_attempt = None;
    }
    state.job = Some(OneShot::spawn_wake_optional(
        || driver_control::connect(),
        wake,
    ));
    true
}

/// Polls the active probe task. On completion updates the failure backoff.
pub(crate) fn poll_background_probe() -> Option<ProbeResult> {
    let mut state = lock_probe();
    let job = state.job.as_mut()?;
    let result = match job.poll() {
        OneShotPoll::Pending => return None,
        OneShotPoll::Ready(result) => result,
        OneShotPoll::Failed => Err(KernelError::Backend(
            crate::application::error::BackendError::other("driver probe task failed"),
        )),
    };
    state.job = None;
    match &result {
        Ok(()) => {
            state.backoff = INITIAL_BACKOFF;
            state.next_attempt = None;
        }
        Err(error) => {
            let delay = state.backoff.max(INITIAL_BACKOFF);
            state.next_attempt = Some(Instant::now() + delay);
            state.backoff = (delay * 2).min(MAX_BACKOFF);
            log::debug!("background driver probe failed: {error}");
        }
    }
    Some(ProbeResult {
        success: result.is_ok(),
        state: driver_control::connection_state(),
        error: result.err().map(|error| error.to_string()),
    })
}

/// Clears the failure backoff after an explicit connect/unload action.
pub(crate) fn reset_probe_backoff() {
    let mut state = lock_probe();
    state.next_attempt = None;
    state.backoff = INITIAL_BACKOFF;
}


