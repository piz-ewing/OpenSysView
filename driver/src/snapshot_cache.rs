use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use wdk_sys::ntddk::{
    ExAcquireResourceExclusiveLite, ExDeleteResourceLite, ExInitializeResourceLite,
    ExReleaseResourceLite,
};
use wdk_sys::{ERESOURCE, NTSTATUS};

const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATUS_INVALID_DEVICE_STATE: NTSTATUS = 0xC000_0184_u32 as i32;

extern "system" {
    fn KeDelayExecutionThread(wait_mode: i8, alertable: u8, interval: *const i64) -> NTSTATUS;
}

struct Snapshot<T> {
    key: (u32, u64),
    entries: Vec<T>,
}

/// A paged, revocable single-snapshot cache. Cursor 0 requests rebuild the
/// snapshot; later cursor pages reuse it so read-only pagination does not
/// re-enumerate the same process state for every page.
pub struct SnapshotCache<T> {
    resource: UnsafeCell<MaybeUninit<ERESOURCE>>,
    state: UnsafeCell<Option<Snapshot<T>>>,
    ready: AtomicBool,
    shutting_down: AtomicBool,
    active: AtomicU32,
}

unsafe impl<T: Send> Sync for SnapshotCache<T> {}

struct ActiveGuard<'a, T>(&'a SnapshotCache<T>);

impl<T> Drop for ActiveGuard<'_, T> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}

struct ResourceGuard(*mut ERESOURCE);

impl Drop for ResourceGuard {
    fn drop(&mut self) {
        unsafe {
            ExReleaseResourceLite(self.0);
        }
    }
}

impl<T: Send> SnapshotCache<T> {
    pub const fn new() -> Self {
        Self {
            resource: UnsafeCell::new(MaybeUninit::uninit()),
            state: UnsafeCell::new(None),
            ready: AtomicBool::new(false),
            shutting_down: AtomicBool::new(true),
            active: AtomicU32::new(0),
        }
    }

    fn resource_ptr(&self) -> *mut ERESOURCE {
        unsafe { (*self.resource.get()).as_mut_ptr() }
    }

    fn enter_active(&self) -> Result<ActiveGuard<'_, T>, NTSTATUS> {
        if !self.ready.load(Ordering::Acquire) || self.shutting_down.load(Ordering::Acquire) {
            return Err(STATUS_INVALID_DEVICE_STATE);
        }
        self.active.fetch_add(1, Ordering::AcqRel);
        if self.shutting_down.load(Ordering::Acquire) || !self.ready.load(Ordering::Acquire) {
            self.active.fetch_sub(1, Ordering::AcqRel);
            return Err(STATUS_INVALID_DEVICE_STATE);
        }
        Ok(ActiveGuard(self))
    }

    pub fn init(&self) -> bool {
        if self.ready.load(Ordering::Acquire) {
            return true;
        }
        let status = unsafe { ExInitializeResourceLite(self.resource_ptr()) };
        if !crate::util::nt_success(status) {
            return false;
        }
        unsafe {
            *self.state.get() = None;
        }
        self.active.store(0, Ordering::Release);
        self.shutting_down.store(false, Ordering::Release);
        self.ready.store(true, Ordering::Release);
        true
    }

    pub fn shutdown(&self) {
        if !self.ready.swap(false, Ordering::AcqRel) {
            return;
        }
        self.shutting_down.store(true, Ordering::Release);
        let interval: i64 = -10_000;
        while self.active.load(Ordering::Acquire) != 0 {
            unsafe {
                KeDelayExecutionThread(0, 0, &interval);
            }
        }
        let guard = unsafe {
            ExAcquireResourceExclusiveLite(self.resource_ptr(), 1);
            ResourceGuard(self.resource_ptr())
        };
        unsafe {
            *self.state.get() = None;
        }
        drop(guard);
        unsafe {
            let _ = ExDeleteResourceLite(self.resource_ptr());
        }
    }

    pub fn with_snapshot<R>(
        &self,
        key: (u32, u64),
        refresh: bool,
        build: impl FnOnce() -> Result<Vec<T>, NTSTATUS>,
        read: impl FnOnce(&[T]) -> Result<R, NTSTATUS>,
    ) -> Result<R, NTSTATUS> {
        let _active = self.enter_active()?;
        unsafe {
            ExAcquireResourceExclusiveLite(self.resource_ptr(), 1);
        }
        let _guard = ResourceGuard(self.resource_ptr());
        let state = unsafe { &mut *self.state.get() };
        let needs_build = refresh || state.as_ref().is_none_or(|snapshot| snapshot.key != key);
        if needs_build {
            match build() {
                Ok(entries) => {
                    *state = Some(Snapshot { key, entries });
                }
                Err(status) => {
                    if state.as_ref().is_some_and(|snapshot| snapshot.key != key) {
                        *state = None;
                    }
                    return Err(status);
                }
            }
        }
        let Some(snapshot) = state.as_ref() else {
            return Err(STATUS_INSUFFICIENT_RESOURCES);
        };
        read(&snapshot.entries)
    }
}
