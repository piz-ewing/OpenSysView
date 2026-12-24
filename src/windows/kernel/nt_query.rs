//! NtQuerySystemInformation / NtQueryObject 动态缓冲查询模板。
use std::ffi::c_void;

use windows_sys::Win32::Foundation::HANDLE;

use super::nt::{NtQueryObject, NtQuerySystemInformation};

pub(crate) const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
const MAX_ATTEMPTS: usize = 8;

pub(crate) struct NtBuffer {
    words: Vec<u64>,
    len: usize,
}

impl NtBuffer {
    fn new(words: Vec<u64>, returned: u32) -> Self {
        let capacity = words.len() * core::mem::size_of::<u64>();
        let len = if returned == 0 {
            capacity
        } else {
            (returned as usize).min(capacity)
        };
        Self { words, len }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        // SAFETY: words 是连续已初始化内存；len 不超过已分配容量。
        unsafe { core::slice::from_raw_parts(self.words.as_ptr().cast::<u8>(), self.len) }
    }

    pub(crate) fn capacity_bytes(&self) -> usize {
        self.words.len() * core::mem::size_of::<u64>()
    }
}

fn next_length(returned: u32, capacity: usize, max: usize) -> Result<usize, i32> {
    let next = (returned as usize)
        .max(capacity.saturating_mul(2))
        .min(max.max(capacity));
    if next <= capacity {
        return Err(STATUS_INFO_LENGTH_MISMATCH);
    }
    Ok(next)
}

/// 查询 NtQuerySystemInformation：自动扩容重试，返回 8 字节对齐的缓冲。
pub(crate) fn query_system_information(
    class: u32,
    initial: usize,
    max: usize,
) -> Result<NtBuffer, i32> {
    let mut capacity = initial.max(1);
    for _ in 0..MAX_ATTEMPTS {
        let words_len = capacity.div_ceil(8).max(1);
        let mut words = vec![0u64; words_len];
        let mut returned = 0u32;
        let status = unsafe {
            NtQuerySystemInformation(
                class,
                words.as_mut_ptr().cast::<c_void>(),
                (words.len() * 8) as u32,
                &mut returned,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            capacity = next_length(returned, words.len() * 8, max)?;
            continue;
        }
        if status < 0 {
            return Err(status);
        }
        return Ok(NtBuffer::new(words, returned));
    }
    Err(STATUS_INFO_LENGTH_MISMATCH)
}

/// 查询 NtQueryObject：自动扩容重试。
pub(crate) fn query_object_information(
    handle: HANDLE,
    class: u32,
    initial: usize,
    max: usize,
) -> Result<NtBuffer, i32> {
    let mut capacity = initial.max(1);
    for _ in 0..MAX_ATTEMPTS {
        let words_len = capacity.div_ceil(8).max(1);
        let mut words = vec![0u64; words_len];
        let mut returned = 0u32;
        let status = unsafe {
            NtQueryObject(
                handle,
                class,
                words.as_mut_ptr().cast::<c_void>(),
                (words.len() * 8) as u32,
                &mut returned,
            )
        };
        if status == STATUS_INFO_LENGTH_MISMATCH {
            capacity = next_length(returned, words.len() * 8, max)?;
            continue;
        }
        if status < 0 {
            return Err(status);
        }
        return Ok(NtBuffer::new(words, returned));
    }
    Err(STATUS_INFO_LENGTH_MISMATCH)
}
