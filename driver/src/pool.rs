use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::ptr::{self, NonNull};
use wdk_sys::ntddk::{ExAllocatePool2, ExFreePool};
use wdk_sys::{POOL_FLAG_NON_PAGED, POOL_FLAG_PAGED};

pub const POOL_TAG: u32 = u32::from_ne_bytes(*b"OSVd");
const POOL_ALIGNMENT: usize = 16;

pub struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return ptr::null_mut();
        }
        if layout.align() <= POOL_ALIGNMENT {
            return unsafe {
                ExAllocatePool2(POOL_FLAG_PAGED, layout.size() as u64, POOL_TAG) as *mut u8
            };
        }

        let Some(total) = layout
            .size()
            .checked_add(layout.align())
            .and_then(|size| size.checked_add(core::mem::size_of::<usize>()))
        else {
            return ptr::null_mut();
        };
        let raw = unsafe { ExAllocatePool2(POOL_FLAG_PAGED, total as u64, POOL_TAG) as *mut u8 };
        if raw.is_null() {
            return ptr::null_mut();
        }
        let aligned = (raw as usize + core::mem::size_of::<usize>() + layout.align() - 1)
            & !(layout.align() - 1);
        unsafe {
            (aligned as *mut usize).write(raw as usize);
        }
        aligned as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        if layout.align() <= POOL_ALIGNMENT {
            unsafe {
                ExFreePool(ptr.cast());
            }
            return;
        }
        let original = unsafe {
            ((ptr as *const usize).sub(1)).read() as *mut u8
        };
        unsafe {
            ExFreePool(original.cast());
        }
    }
}

pub fn alloc_nonpaged(size: usize) -> Option<NonNull<u8>> {
    if size == 0 {
        return None;
    }
    let ptr = unsafe { ExAllocatePool2(POOL_FLAG_NON_PAGED, size as u64, POOL_TAG) as *mut u8 };
    NonNull::new(ptr)
}

pub fn alloc_paged(size: usize) -> Option<NonNull<u8>> {
    if size == 0 {
        return None;
    }
    let ptr = unsafe { ExAllocatePool2(POOL_FLAG_PAGED, size as u64, POOL_TAG) as *mut u8 };
    NonNull::new(ptr)
}

pub unsafe fn free_pool(ptr: NonNull<u8>) {
    unsafe {
        ExFreePool(ptr.as_ptr().cast::<c_void>());
    }
}

pub struct RequestBuf {
    ptr: NonNull<u8>,
    len: usize,
}

impl RequestBuf {
    pub fn new(len: usize) -> Option<Self> {
        let ptr = alloc_paged(len)?;
        Some(Self { ptr, len })
    }

    pub fn as_slice(&self) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr.as_ptr()
    }
}

impl Drop for RequestBuf {
    fn drop(&mut self) {
        unsafe {
            free_pool(self.ptr);
        }
    }
}
