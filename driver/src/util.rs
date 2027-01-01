use core::ffi::c_void;
use core::ptr::null_mut;
use wdk_sys::{NTSTATUS, OBJECT_ATTRIBUTES, PUNICODE_STRING, UNICODE_STRING};

pub fn nt_success(status: NTSTATUS) -> bool {
    status >= 0
}

#[derive(Clone, Copy)]
pub struct WideBuf<const N: usize> {
    buf: [u16; N],
    len: usize,
}

impl<const N: usize> WideBuf<N> {
    pub const fn empty() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub fn from_str(value: &str) -> Option<Self> {
        let mut out = Self::empty();
        if out.push_str(value) {
            Some(out)
        } else {
            None
        }
    }

    pub fn from_u16(value: &[u16]) -> Option<Self> {
        let mut out = Self::empty();
        if out.push_wide(value) {
            Some(out)
        } else {
            None
        }
    }

    pub fn push_str(&mut self, value: &str) -> bool {
        for unit in value.encode_utf16() {
            if !self.push_u16(unit) {
                return false;
            }
        }
        true
    }

    pub fn push_wide(&mut self, value: &[u16]) -> bool {
        if self.len + value.len() > N {
            return false;
        }
        self.buf[self.len..self.len + value.len()].copy_from_slice(value);
        self.len += value.len();
        true
    }

    pub fn push_u16(&mut self, value: u16) -> bool {
        if self.len >= N {
            return false;
        }
        self.buf[self.len] = value;
        self.len += 1;
        true
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[u16] {
        &self.buf[..self.len]
    }

    pub fn truncate_trailing_nul(&mut self) {
        while self.len > 0 && self.buf[self.len - 1] == 0 {
            self.len -= 1;
        }
    }

    pub fn as_unicode(&self) -> UNICODE_STRING {
        let byte_len = (self.len * 2) as u16;
        UNICODE_STRING {
            Length: byte_len,
            MaximumLength: byte_len,
            Buffer: self.buf.as_ptr() as *mut u16,
        }
    }
}

pub unsafe fn unicode_slice<'a>(value: *const UNICODE_STRING) -> Option<&'a [u16]> {
    if value.is_null() {
        return None;
    }
    let value = unsafe { &*value };
    if value.Length % 2 != 0 {
        return None;
    }
    if value.Buffer.is_null() {
        return (value.Length == 0).then_some(&[][..]);
    }
    Some(unsafe {
        core::slice::from_raw_parts(value.Buffer, (value.Length / 2) as usize)
    })
}

pub fn object_attributes(
    name: *const UNICODE_STRING,
    attributes: u32,
    security_descriptor: *mut c_void,
) -> OBJECT_ATTRIBUTES {
    OBJECT_ATTRIBUTES {
        Length: core::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: null_mut(),
        ObjectName: name as PUNICODE_STRING,
        Attributes: attributes,
        SecurityDescriptor: security_descriptor,
        SecurityQualityOfService: null_mut(),
    }
}

pub fn current_tid() -> usize {
    unsafe { wdk_sys::ntddk::PsGetCurrentThreadId() as usize }
}

pub fn at_passive() -> bool {
    unsafe { wdk_sys::ntddk::KeGetCurrentIrql() == 0 }
}

/// Callbacks that touch pageable data or call APC-level-only file/registry/object APIs
/// must not run at DISPATCH_LEVEL.
pub fn at_or_below_apc() -> bool {
    unsafe { wdk_sys::ntddk::KeGetCurrentIrql() <= 1 }
}

/// Paths touching nonpaged data or spinlocks from WFP/NDIS callouts may run at DISPATCH_LEVEL.
pub fn at_or_below_dispatch() -> bool {
    unsafe { wdk_sys::ntddk::KeGetCurrentIrql() <= 2 }
}
