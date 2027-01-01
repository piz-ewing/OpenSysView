//! Driver connection lifecycle state machine.

use crate::application::error::KernelError;
use std::sync::{Condvar, LazyLock, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Closing,
    Draining,
    VersionMismatch,
}

pub(super) struct DriverLifecycleInner {
    state: DriverConnectionState,
    in_flight: usize,
    close_requested: bool,
}

pub(super) struct DriverLifecycle {
    inner: Mutex<DriverLifecycleInner>,
    drained: Condvar,
}

impl DriverLifecycle {
    pub(super) fn new() -> Self {
        Self {
            inner: Mutex::new(DriverLifecycleInner {
                state: DriverConnectionState::Disconnected,
                in_flight: 0,
                close_requested: false,
            }),
            drained: Condvar::new(),
        }
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, DriverLifecycleInner> {
        self.inner
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    pub(super) fn state(&self) -> DriverConnectionState {
        self.lock().state
    }

    pub(super) fn is_connected(&self) -> bool {
        self.state() == DriverConnectionState::Connected
    }

    pub(super) fn is_closing(&self) -> bool {
        let inner = self.lock();
        inner.close_requested
            || matches!(
                inner.state,
                DriverConnectionState::Closing | DriverConnectionState::Draining
            )
    }

    pub(super) fn connect_with(
        &self,
        connect: impl FnOnce() -> Result<(), KernelError>,
        disconnect: impl FnOnce(),
        on_connected: impl FnOnce(),
    ) -> Result<(), KernelError> {
        let mut inner = self.lock();
        loop {
            if inner.close_requested
                || matches!(
                    inner.state,
                    DriverConnectionState::Closing | DriverConnectionState::Draining
                )
            {
                inner = self
                    .drained
                    .wait(inner)
                    .unwrap_or_else(|error| error.into_inner());
                continue;
            }
            match inner.state {
                DriverConnectionState::Connected => return Ok(()),
                DriverConnectionState::Connecting => {
                    inner = self
                        .drained
                        .wait(inner)
                        .unwrap_or_else(|error| error.into_inner());
                    continue;
                }
                DriverConnectionState::Disconnected | DriverConnectionState::VersionMismatch => {
                    if inner.in_flight != 0 {
                        inner = self
                            .drained
                            .wait(inner)
                            .unwrap_or_else(|error| error.into_inner());
                        continue;
                    }
                    inner.state = DriverConnectionState::Connecting;
                    break;
                }
                DriverConnectionState::Closing | DriverConnectionState::Draining => {
                    unreachable!("closing states are handled above")
                }
            }
        }
        drop(inner);

        let result = connect();
        let mut inner = self.lock();
        match result {
            Ok(()) => {
                if inner.close_requested || inner.state != DriverConnectionState::Connecting {
                    drop(inner);
                    disconnect();
                    self.drained.notify_all();
                    return Err(KernelError::DriverClosing);
                }
                inner.state = DriverConnectionState::Connected;
                drop(inner);
                on_connected();
                let aborted = {
                    let inner = self.lock();
                    inner.close_requested || inner.state != DriverConnectionState::Connected
                };
                self.drained.notify_all();
                if aborted {
                    Err(KernelError::DriverClosing)
                } else {
                    Ok(())
                }
            }
            Err(error) => {
                if inner.state == DriverConnectionState::Connecting {
                    inner.state = if matches!(
                        error,
                        KernelError::VersionMismatch { .. }
                            | KernelError::DriverVersionMismatch { .. }
                    ) {
                        DriverConnectionState::VersionMismatch
                    } else {
                        DriverConnectionState::Disconnected
                    };
                }
                drop(inner);
                self.drained.notify_all();
                Err(error)
            }
        }
    }

    #[cfg(test)]
    pub(super) fn request_disconnect(&self) {
        let mut inner = self.lock();
        inner.close_requested = true;
        inner.state = if inner.in_flight > 0 {
            DriverConnectionState::Draining
        } else {
            DriverConnectionState::Closing
        };
        drop(inner);
        self.drained.notify_all();
    }

    pub(super) fn disconnect_with(&self, disconnect: impl FnOnce()) {
        let mut inner = self.lock();
        inner.close_requested = true;
        inner.state = if inner.in_flight > 0 {
            DriverConnectionState::Draining
        } else {
            DriverConnectionState::Closing
        };
        while inner.in_flight != 0 {
            inner = self
                .drained
                .wait(inner)
                .unwrap_or_else(|error| error.into_inner());
        }
        inner.state = DriverConnectionState::Closing;
        drop(inner);
        disconnect();
        let mut inner = self.lock();
        inner.close_requested = false;
        inner.state = DriverConnectionState::Disconnected;
        drop(inner);
        self.drained.notify_all();
    }

    pub(super) fn begin_request(
        &self,
        require_connected: bool,
    ) -> Result<DriverInFlightGuard<'_>, KernelError> {
        let mut inner = self.lock();
        if inner.close_requested
            || matches!(
                inner.state,
                DriverConnectionState::Closing | DriverConnectionState::Draining
            )
        {
            return Err(KernelError::DriverClosing);
        }
        if require_connected && inner.state != DriverConnectionState::Connected {
            return Err(KernelError::DriverNotConnected);
        }
        inner.in_flight += 1;
        drop(inner);
        Ok(DriverInFlightGuard { lifecycle: self })
    }

    pub(super) fn mark_disconnected(&self) {
        let mut inner = self.lock();
        if inner.state == DriverConnectionState::Connected {
            inner.state = DriverConnectionState::Disconnected;
            drop(inner);
            crate::windows::kernel::offsets::clear_bound_offsets();
            self.drained.notify_all();
        }
    }

    pub(super) fn monitor_with(
        &self,
        status: impl FnOnce() -> Result<u32, KernelError>,
        disconnect: impl Fn(),
    ) -> DriverConnectionState {
        if self.is_closing() {
            return self.state();
        }
        match self.state() {
            DriverConnectionState::Connecting
            | DriverConnectionState::Closing
            | DriverConnectionState::Draining
            | DriverConnectionState::Disconnected
            | DriverConnectionState::VersionMismatch => self.state(),
            DriverConnectionState::Connected => {
                match status() {
                    Ok(lifecycle) if lifecycle == opensysview_proto::lifecycle::SHUTTING_DOWN => {
                        disconnect();
                        self.mark_disconnected();
                    }
                    Err(error) if error.is_connection_lost() => {
                        self.mark_disconnected();
                    }
                    Err(error) => {
                        log::debug!("driver health check failed: {error}");
                    }
                    Ok(_) => {}
                }
                self.state()
            }
        }
    }
}

pub(super) static DRIVER_LIFECYCLE: LazyLock<DriverLifecycle> = LazyLock::new(DriverLifecycle::new);

pub(super) struct DriverInFlightGuard<'a> {
    lifecycle: &'a DriverLifecycle,
}

impl Drop for DriverInFlightGuard<'_> {
    fn drop(&mut self) {
        let mut inner = self.lifecycle.lock();
        inner.in_flight = inner.in_flight.saturating_sub(1);
        if inner.in_flight == 0 {
            if inner.close_requested && inner.state == DriverConnectionState::Draining {
                inner.state = DriverConnectionState::Closing;
            }
            drop(inner);
            self.lifecycle.drained.notify_all();
        }
    }
}

pub(super) fn handle_driver_connected() {
    if let Some(info) = crate::windows::kernel::flt_client::hello_info() {
        log::info!(
            "Connected to OpenSysView driver: version=0x{:08X} os={}.{}.{} capabilities=0x{:08X}",
            info.driver_version,
            info.os_major,
            info.os_minor,
            info.os_build,
            info.capabilities
        );
    }
    crate::windows::kernel::offsets::on_driver_connected();
}

/// 连接驱动。状态机负责 Connecting/Connected/VersionMismatch/Disconnected 转换与在途排空。
pub(crate) fn connect() -> Result<(), KernelError> {
    DRIVER_LIFECYCLE.connect_with(
        crate::windows::kernel::flt_client::connect,
        crate::windows::kernel::flt_client::disconnect,
        handle_driver_connected,
    )
}

pub(crate) fn connection_state() -> DriverConnectionState {
    DRIVER_LIFECYCLE.state()
}

pub(crate) fn is_connected() -> bool {
    if !DRIVER_LIFECYCLE.is_connected() {
        return false;
    }
    if crate::windows::kernel::flt_client::is_connected() {
        true
    } else {
        DRIVER_LIFECYCLE.mark_disconnected();
        false
    }
}

/// 后台连接探活：只检查并上报当前连接状态，重连由 application 的连接探针统一调度。
pub(crate) fn monitor_connection() -> DriverConnectionState {
    DRIVER_LIFECYCLE.monitor_with(
        || {
            crate::windows::kernel::flt_client::status()
                .map(|status| status.lifecycle)
        },
        || crate::windows::kernel::flt_client::disconnect(),
    )
}

