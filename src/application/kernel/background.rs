//! Background jobs shared by kernel UI surfaces without adding App state.
//!
//! The offset status refresh and unloaded-driver cache cleanup are heavy
//! operations that must run on a OneShot worker while the UI keeps rendering
//! the previous rows until a new result arrives.

use crate::application::error::KernelError;
use crate::services::background::{OneShot, OneShotPoll, Wake};
use crate::windows::kernel::drivers::UnloadedDriverSource;
use crate::windows::kernel::offsets::status::{self, OffsetStatusUiState};
use std::sync::{LazyLock, Mutex};

static STATUS_REFRESH_JOB: LazyLock<Mutex<Option<OneShot<OffsetStatusUiState>>>> =
    LazyLock::new(|| Mutex::new(None));
static CLEAR_CACHE_JOB: LazyLock<
    Mutex<Option<OneShot<(UnloadedDriverSource, Result<(), KernelError>)>>>,
> = LazyLock::new(|| Mutex::new(None));

pub(crate) fn offset_status_refresh_pending() -> bool {
    STATUS_REFRESH_JOB
        .lock()
        .map(|job| job.is_some())
        .unwrap_or(false)
}

pub(crate) fn submit_offset_status_refresh(wake: Option<Wake>) -> bool {
    let mut guard = STATUS_REFRESH_JOB
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if guard.is_some() {
        return false;
    }
    *guard = Some(OneShot::spawn_wake_optional(
        || status::refresh_ui_state(),
        wake,
    ));
    true
}

pub(crate) fn poll_offset_status_refresh() -> Option<Result<OffsetStatusUiState, ()>> {
    let mut guard = STATUS_REFRESH_JOB
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let job = guard.as_mut()?;
    match job.poll() {
        OneShotPoll::Pending => None,
        OneShotPoll::Ready(state) => {
            guard.take();
            Some(Ok(state))
        }
        OneShotPoll::Failed => {
            guard.take();
            Some(Err(()))
        }
    }
}

pub(crate) fn clear_unloaded_cache_pending() -> bool {
    CLEAR_CACHE_JOB
        .lock()
        .map(|job| job.is_some())
        .unwrap_or(false)
}

pub(crate) fn submit_clear_unloaded_driver_cache(
    source: UnloadedDriverSource,
    wake: Option<Wake>,
) -> bool {
    let mut guard = CLEAR_CACHE_JOB
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    if guard.is_some() {
        return false;
    }
    *guard = Some(OneShot::spawn_wake_optional(
        move || {
            let result = crate::windows::kernel::driver_control::with_driver(|driver| {
                driver.clear_unloaded_driver_cache(source)
            });
            (source, result)
        },
        wake,
    ));
    true
}

pub(crate) fn poll_clear_unloaded_driver_cache(
) -> Option<(UnloadedDriverSource, Result<(), KernelError>)> {
    let mut guard = CLEAR_CACHE_JOB
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let job = guard.as_mut()?;
    match job.poll() {
        OneShotPoll::Pending => None,
        OneShotPoll::Ready(result) => {
            guard.take();
            Some(result)
        }
        OneShotPoll::Failed => {
            guard.take();
            Some((
                UnloadedDriverSource::MmUnloadedDrivers,
                Err(KernelError::Backend(
                    crate::application::error::BackendError::other(
                        "clear unloaded driver cache task failed",
                    ),
                )),
            ))
        }
    }
}
