use crate::util::{object_attributes, unicode_slice, WideBuf};
use core::ffi::c_void;
use core::ptr::{null_mut, read_unaligned};
use core::sync::atomic::{AtomicU32, Ordering};
use wdk_sys::ntddk::{ZwClose, ZwCreateKey, ZwOpenKey, ZwQueryValueKey, ZwSetValueKey};
use wdk_sys::_KEY_VALUE_INFORMATION_CLASS::KeyValuePartialInformation;
use wdk_sys::{HANDLE, NTSTATUS, STATUS_SUCCESS, UNICODE_STRING};

const STATUS_OBJECT_NAME_NOT_FOUND: NTSTATUS = 0xC000_0034_u32 as i32;
const STATUS_OBJECT_PATH_NOT_FOUND: NTSTATUS = 0xC000_003A_u32 as i32;
const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;
const KEY_ALL_ACCESS: u32 = 0x000F_003F;
const KEY_READ: u32 = 0x0002_0019;
const REG_SZ_VALUE: u32 = 1;
const REG_DWORD_VALUE: u32 = 4;
const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;

pub const DEFAULT_INSTANCE_NAME: &str = "OpenSysView Default Instance";
pub const DEFAULT_ALTITUDE: &str = "405005";

static CACHED_BUILD: AtomicU32 = AtomicU32::new(0);

#[repr(C)]
struct PartialValueHeader {
    title_index: u32,
    value_type: u32,
    data_length: u32,
}

struct NtHandle(HANDLE);

impl NtHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for NtHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let _ = unsafe { ZwClose(self.0) };
        }
    }
}

#[repr(C)]
struct RtlOsVersionInfoW {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform: u32,
    csd: [u16; 128],
}

extern "system" {
    fn RtlGetVersion(info: *mut RtlOsVersionInfoW) -> NTSTATUS;
}

pub fn os_version() -> (u32, u32, u32) {
    let mut info: RtlOsVersionInfoW = unsafe { core::mem::zeroed() };
    info.size = core::mem::size_of::<RtlOsVersionInfoW>() as u32;
    let status = unsafe { RtlGetVersion(&mut info) };
    if crate::util::nt_success(status) {
        (info.major, info.minor, info.build)
    } else {
        (0, 0, 0)
    }
}

fn os_build() -> u32 {
    let cached = CACHED_BUILD.load(Ordering::Relaxed);
    if cached != 0 {
        return cached;
    }
    let build = os_version().2;
    CACHED_BUILD.store(build, Ordering::Relaxed);
    build
}

fn open_key(path: &WideBuf<512>, access: u32) -> Result<NtHandle, NTSTATUS> {
    let name = path.as_unicode();
    let mut attributes = object_attributes(
        &name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        null_mut(),
    );
    let mut handle: HANDLE = null_mut();
    let status = unsafe { ZwOpenKey(&mut handle, access, &mut attributes) };
    if crate::util::nt_success(status) {
        Ok(NtHandle(handle))
    } else {
        Err(status)
    }
}

fn create_key(path: &WideBuf<512>) -> Result<NtHandle, NTSTATUS> {
    let name = path.as_unicode();
    let mut attributes = object_attributes(
        &name,
        OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
        null_mut(),
    );
    let mut handle: HANDLE = null_mut();
    let mut disposition = 0u32;
    let status = unsafe {
        ZwCreateKey(
            &mut handle,
            KEY_ALL_ACCESS,
            &mut attributes,
            0,
            null_mut(),
            0,
            &mut disposition,
        )
    };
    if crate::util::nt_success(status) {
        Ok(NtHandle(handle))
    } else {
        Err(status)
    }
}

fn open_or_create_key(path: &WideBuf<512>) -> Result<(NtHandle, bool), NTSTATUS> {
    match open_key(path, KEY_ALL_ACCESS) {
        Ok(key) => Ok((key, false)),
        Err(STATUS_OBJECT_NAME_NOT_FOUND) | Err(STATUS_OBJECT_PATH_NOT_FOUND) => {
            create_key(path).map(|key| (key, true))
        }
        Err(status) => Err(status),
    }
}

fn set_sz_value(key: HANDLE, value_name: &str, value: &str) -> NTSTATUS {
    let Some(name_buf) = WideBuf::<64>::from_str(value_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Some(mut data_buf) = WideBuf::<256>::from_str(value) else {
        return STATUS_INVALID_PARAMETER;
    };
    if !data_buf.push_u16(0) {
        return STATUS_INVALID_PARAMETER;
    }
    let mut name = name_buf.as_unicode();
    let data = data_buf.as_slice();
    unsafe {
        ZwSetValueKey(
            key,
            &mut name,
            0,
            REG_SZ_VALUE,
            data.as_ptr() as *mut c_void,
            (data.len() * 2) as u32,
        )
    }
}

fn set_dword_value(key: HANDLE, value_name: &str, value: u32) -> NTSTATUS {
    let Some(name_buf) = WideBuf::<64>::from_str(value_name) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut name = name_buf.as_unicode();
    let data = value;
    unsafe {
        ZwSetValueKey(
            key,
            &mut name,
            0,
            REG_DWORD_VALUE,
            (&data as *const u32).cast_mut().cast(),
            4,
        )
    }
}

fn query_sz_value<const N: usize>(
    key: HANDLE,
    value_name: &str,
    out: &mut WideBuf<N>,
) -> Result<bool, NTSTATUS> {
    let Some(name_buf) = WideBuf::<64>::from_str(value_name) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let mut name = name_buf.as_unicode();
    let mut buffer = [0u64; 64];
    let mut result_length = 0u32;
    let status = unsafe {
        ZwQueryValueKey(
            key,
            &mut name,
            KeyValuePartialInformation,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * core::mem::size_of::<u64>()) as u32,
            &mut result_length,
        )
    };
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(false);
    }
    if !crate::util::nt_success(status) {
        return Err(status);
    }
    let bytes = buffer.as_ptr().cast::<u8>();
    let header = unsafe { read_unaligned(bytes.cast::<PartialValueHeader>()) };
    if header.value_type != REG_SZ_VALUE {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let data_len = header.data_length as usize;
    let capacity = buffer.len() * core::mem::size_of::<u64>();
    if !data_len.is_multiple_of(2)
        || core::mem::size_of::<PartialValueHeader>() + data_len > capacity
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let data_ptr = unsafe { bytes.add(core::mem::size_of::<PartialValueHeader>()) };
    let units = unsafe {
        core::slice::from_raw_parts(data_ptr.cast::<u16>(), data_len / 2)
    };
    let mut parsed = WideBuf::<N>::from_u16(units).ok_or(STATUS_INVALID_PARAMETER)?;
    parsed.truncate_trailing_nul();
    *out = parsed;
    Ok(true)
}

fn query_dword_value(key: HANDLE, value_name: &str) -> Result<Option<u32>, NTSTATUS> {
    let Some(name_buf) = WideBuf::<64>::from_str(value_name) else {
        return Err(STATUS_INVALID_PARAMETER);
    };
    let mut name = name_buf.as_unicode();
    let mut buffer = [0u64; 16];
    let mut result_length = 0u32;
    let status = unsafe {
        ZwQueryValueKey(
            key,
            &mut name,
            KeyValuePartialInformation,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * core::mem::size_of::<u64>()) as u32,
            &mut result_length,
        )
    };
    if status == STATUS_OBJECT_NAME_NOT_FOUND {
        return Ok(None);
    }
    if !crate::util::nt_success(status) {
        return Err(status);
    }
    let bytes = buffer.as_ptr().cast::<u8>();
    let header = unsafe { read_unaligned(bytes.cast::<PartialValueHeader>()) };
    if header.value_type != REG_DWORD_VALUE || header.data_length != 4 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let value = unsafe {
        read_unaligned(
            bytes
                .add(core::mem::size_of::<PartialValueHeader>())
                .cast::<u32>(),
        )
    };
    Ok(Some(value))
}

fn probe_layout(base: &WideBuf<512>, relative: &str) -> Result<Option<WideBuf<256>>, NTSTATUS> {
    let mut instances_path = *base;
    if !instances_path.push_str(relative) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let instances_key = match open_key(&instances_path, KEY_READ) {
        Ok(key) => key,
        Err(STATUS_OBJECT_NAME_NOT_FOUND) | Err(STATUS_OBJECT_PATH_NOT_FOUND) => return Ok(None),
        Err(status) => return Err(status),
    };
    let mut instance_name = WideBuf::<256>::empty();
    if !query_sz_value(instances_key.raw(), "DefaultInstance", &mut instance_name)? {
        return Ok(None);
    }
    if instance_name.is_empty() {
        return Ok(None);
    }
    let mut instance_path = instances_path;
    if !instance_path.push_str("\\")
        || !instance_path.push_wide(instance_name.as_slice())
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let instance_key = match open_key(&instance_path, KEY_READ) {
        Ok(key) => key,
        Err(STATUS_OBJECT_NAME_NOT_FOUND) | Err(STATUS_OBJECT_PATH_NOT_FOUND) => return Ok(None),
        Err(status) => return Err(status),
    };
    let mut altitude = WideBuf::<64>::empty();
    if query_sz_value(instance_key.raw(), "Altitude", &mut altitude)? && !altitude.is_empty() {
        Ok(Some(instance_name))
    } else {
        Ok(None)
    }
}

fn ensure_layout(
    base: &WideBuf<512>,
    relative: &str,
    default_name: &str,
    default_altitude: &str,
) -> Result<(), NTSTATUS> {
    if relative.starts_with("\\Parameters") {
        let mut parameters_path = *base;
        if !parameters_path.push_str("\\Parameters") {
            return Err(STATUS_INVALID_PARAMETER);
        }
        open_or_create_key(&parameters_path)?;
    }

    let mut instances_path = *base;
    if !instances_path.push_str(relative) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (instances_key, instances_created) = open_or_create_key(&instances_path)?;
    klog_info!(
        "self-heal: instances key {} created={}",
        relative,
        instances_created
    );

    let mut instance_name = WideBuf::<256>::empty();
    let has_default = query_sz_value(instances_key.raw(), "DefaultInstance", &mut instance_name)?;
    if !has_default || instance_name.is_empty() {
        let status = set_sz_value(instances_key.raw(), "DefaultInstance", default_name);
        if !crate::util::nt_success(status) {
            return Err(status);
        }
        instance_name = WideBuf::from_str(default_name).ok_or(STATUS_INVALID_PARAMETER)?;
        klog_info!("self-heal: wrote DefaultInstance={}", default_name);
    }

    let mut instance_path = instances_path;
    if !instance_path.push_str("\\")
        || !instance_path.push_wide(instance_name.as_slice())
    {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let (instance_key, instance_created) = open_or_create_key(&instance_path)?;
    klog_info!("self-heal: instance key created={}", instance_created);

    let mut altitude = WideBuf::<64>::empty();
    if query_sz_value(instance_key.raw(), "Altitude", &mut altitude)? && !altitude.is_empty() {
        klog_info!("self-heal: keeping existing Altitude (len={})", altitude.len());
    } else {
        let status = set_sz_value(instance_key.raw(), "Altitude", default_altitude);
        if !crate::util::nt_success(status) {
            return Err(status);
        }
        klog_info!("self-heal: wrote Altitude={}", default_altitude);
    }

    if query_dword_value(instance_key.raw(), "Flags")?.is_none() {
        let status = set_dword_value(instance_key.raw(), "Flags", 0);
        if !crate::util::nt_success(status) {
            return Err(status);
        }
        klog_info!("self-heal: wrote Flags=0");
    }

    Ok(())
}

pub unsafe fn ensure_filter_instances(registry_path: *const UNICODE_STRING) -> NTSTATUS {
    let Some(raw_name) = (unsafe { unicode_slice(registry_path) }) else {
        klog_error!("registry self-heal: RegistryPath is null or invalid");
        return STATUS_INVALID_PARAMETER;
    };
    let Some(base) = WideBuf::<512>::from_u16(raw_name) else {
        klog_error!("registry self-heal: RegistryPath too long");
        return STATUS_INVALID_PARAMETER;
    };
    if base.is_empty() {
        klog_error!("registry self-heal: RegistryPath is empty");
        return STATUS_INVALID_PARAMETER;
    }

    match probe_layout(&base, "\\Instances") {
        Ok(Some(_)) => {
            klog_info!("registry: using existing legacy Instances config");
            return STATUS_SUCCESS;
        }
        Ok(None) => {}
        Err(status) => {
            klog_error!("registry: probe legacy Instances failed 0x{:08X}", status as u32);
            return status;
        }
    }

    match probe_layout(&base, "\\Parameters\\Instances") {
        Ok(Some(_)) => {
            klog_info!("registry: using existing Parameters\\Instances config");
            return STATUS_SUCCESS;
        }
        Ok(None) => {}
        Err(status) => {
            klog_error!(
                "registry: probe Parameters\\Instances failed 0x{:08X}",
                status as u32
            );
            return status;
        }
    }

    let build = os_build();
    let relative = if build >= 26100 {
        "\\Parameters\\Instances"
    } else {
        "\\Instances"
    };
    klog_info!(
        "registry: no minifilter instance config found (build {}), creating {}",
        build,
        relative
    );
    match ensure_layout(&base, relative, DEFAULT_INSTANCE_NAME, DEFAULT_ALTITUDE) {
        Ok(()) => {
            klog_info!("registry: instance config ready");
            STATUS_SUCCESS
        }
        Err(status) => {
            klog_error!("registry: self-heal failed status 0x{:08X}", status as u32);
            status
        }
    }
}
