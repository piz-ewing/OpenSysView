#![no_std]
#![allow(non_camel_case_types, non_snake_case)]

extern crate alloc;
extern crate wdk_panic;

mod util;
mod pool;
mod snapshot_cache;
mod flt;
#[macro_use]
mod log;
mod registry;
mod lifecycle;
mod payload;
mod exports;
mod memory;
mod file_ops;
mod process;
mod system_handles;
mod tables;
mod modules;
mod offset_manifest;
mod offset_context;
mod offsets;
mod monitor;
mod rules;
mod intercept;
mod network_rules;
mod control;
mod authorize;
mod comm_port;

use wdk_sys::{NTSTATUS, PCUNICODE_STRING, PDRIVER_OBJECT};

#[global_allocator]
static GLOBAL_ALLOCATOR: pool::KernelAllocator = pool::KernelAllocator;

/// Kernel driver entry point invoked by the I/O manager.
///
/// # Safety
/// `driver_object` and `registry_path` must be valid kernel pointers supplied by the OS loader.
#[export_name = "DriverEntry"]
pub unsafe extern "system" fn driver_entry(
    driver_object: PDRIVER_OBJECT,
    registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    unsafe { lifecycle::driver_entry(driver_object, registry_path) }
}
