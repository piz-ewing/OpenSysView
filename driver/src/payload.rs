use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use opensysview_proto::{ProtoStruct, MAX_PAYLOAD_SIZE};
use wdk_sys::NTSTATUS;

const STATUS_INSUFFICIENT_RESOURCES: NTSTATUS = 0xC000_009A_u32 as i32;
const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023_u32 as i32;
const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000_000D_u32 as i32;

pub struct PayloadBuf {
    buf: Vec<u8>,
    capacity: usize,
    failed: Option<NTSTATUS>,
}

impl PayloadBuf {
    pub fn new(capacity: usize) -> Result<Self, NTSTATUS> {
        let capacity = capacity.min(MAX_PAYLOAD_SIZE as usize);
        let mut buf = Vec::new();
        buf.try_reserve_exact(capacity)
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        Ok(Self {
            buf,
            capacity,
            failed: None,
        })
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn fail(&mut self, status: NTSTATUS) -> NTSTATUS {
        if self.failed.is_none() {
            self.failed = Some(status);
        }
        status
    }

    pub fn finish(self) -> Result<Vec<u8>, NTSTATUS> {
        match self.failed {
            Some(status) => Err(status),
            None => Ok(self.buf),
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) -> Result<(), NTSTATUS> {
        if self.buf.len().saturating_add(bytes.len()) > self.capacity {
            return Err(self.fail(STATUS_BUFFER_TOO_SMALL));
        }
        if self.buf.try_reserve(bytes.len()).is_err() {
            return Err(self.fail(STATUS_INSUFFICIENT_RESOURCES));
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn push_struct<T: ProtoStruct>(&mut self, value: &T) -> Result<(), NTSTATUS> {
        let start = self.buf.len();
        if start.saturating_add(T::SIZE) > self.capacity {
            return Err(self.fail(STATUS_BUFFER_TOO_SMALL));
        }
        if self.buf.try_reserve(T::SIZE).is_err() {
            return Err(self.fail(STATUS_INSUFFICIENT_RESOURCES));
        }
        self.buf.resize(start + T::SIZE, 0);
        if !value.encode_to(&mut self.buf[start..]) {
            return Err(self.fail(STATUS_INVALID_PARAMETER));
        }
        Ok(())
    }

    pub fn write_struct_at<T: ProtoStruct>(&mut self, offset: usize, value: &T) -> bool {
        if offset.saturating_add(T::SIZE) > self.buf.len() {
            self.fail(STATUS_INVALID_PARAMETER);
            return false;
        }
        let encoded = value.encode_to(&mut self.buf[offset..offset + T::SIZE]);
        if !encoded {
            self.fail(STATUS_INVALID_PARAMETER);
        }
        encoded
    }

    /// Sticky-error API: on any failure the buffer records the first NTSTATUS
    /// and `finish()` returns it, so callers cannot accidentally emit a
    /// truncated page as success.
    pub fn begin_table_row(&mut self, cell_count: u16) {
        if self.failed.is_some() {
            return;
        }
        if self.push_bytes(&cell_count.to_le_bytes()).is_err() {
            return;
        }
        let _ = self.push_bytes(&0u16.to_le_bytes());
    }


    pub fn push_table_cell(&mut self, text: &str) {
        if self.failed.is_some() {
            return;
        }
        let units = text.encode_utf16().count();
        let bytes = units.saturating_mul(2);
        if bytes > u32::MAX as usize {
            self.fail(STATUS_INVALID_PARAMETER);
            return;
        }
        let total = 4usize.saturating_add(bytes);
        if self.buf.len().saturating_add(total) > self.capacity {
            self.fail(STATUS_BUFFER_TOO_SMALL);
            return;
        }
        if self.buf.try_reserve(total).is_err() {
            self.fail(STATUS_INSUFFICIENT_RESOURCES);
            return;
        }
        let start = self.buf.len();
        self.buf.resize(start + total, 0);
        self.buf[start..start + 4].copy_from_slice(&(bytes as u32).to_le_bytes());
        let mut cursor = start + 4;
        for unit in text.encode_utf16() {
            let encoded = unit.to_le_bytes();
            self.buf[cursor..cursor + 2].copy_from_slice(&encoded);
            cursor += 2;
        }
    }

    pub fn push_cell_fmt(&mut self, args: fmt::Arguments<'_>) {
        if self.failed.is_some() {
            return;
        }
        let mut cell = CellBuf::new();
        if core::fmt::write(&mut cell, args).is_err() {
            self.fail(STATUS_BUFFER_TOO_SMALL);
            return;
        }
        self.push_table_cell(cell.as_str());
    }
}

pub fn try_string_from(text: &str) -> Result<String, NTSTATUS> {
    let mut out = String::new();
    out.try_reserve_exact(text.len())
        .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
    out.push_str(text);
    Ok(out)
}

pub fn format_to_string(args: fmt::Arguments<'_>) -> Result<String, NTSTATUS> {
    let mut cell = CellBuf::new();
    if core::fmt::write(&mut cell, args).is_err() {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    try_string_from(cell.as_str())
}

struct CellBuf {
    buf: [u8; 512],
    len: usize,
}

impl CellBuf {
    fn new() -> Self {
        Self {
            buf: [0; 512],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for CellBuf {
    fn write_str(&mut self, value: &str) -> fmt::Result {
        for character in value.chars() {
            let mut encoded = [0u8; 4];
            let bytes = character.encode_utf8(&mut encoded).as_bytes();
            if self.len + bytes.len() > self.buf.len() {
                return Err(fmt::Error);
            }
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
        }
        Ok(())
    }
}
