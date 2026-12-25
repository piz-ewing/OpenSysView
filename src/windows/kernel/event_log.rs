#![allow(non_upper_case_globals)]
//! Windows 事件日志读取：通过 wevtapi 类型化渲染系统字段与消息文本。
use std::mem::size_of;
use std::ptr;

use crate::application::error::BackendError;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, GetLastError,
};
use windows_sys::Win32::System::Diagnostics::Debug::FormatMessageW;
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_VARIANT, EVT_VARIANT_TYPE_ARRAY, EvtClose, EvtCreateRenderContext,
    EvtFormatMessage, EvtFormatMessageEvent, EvtNext, EvtQuery, EvtQueryChannelPath,
    EvtQueryReverseDirection, EvtRender, EvtRenderContextSystem, EvtRenderEventValues,
    EvtSystemEventID, EvtSystemKeywords, EvtSystemLevel, EvtSystemProviderName,
    EvtSystemTimeCreated, EvtVarTypeByte, EvtVarTypeFileTime, EvtVarTypeNull, EvtVarTypeString,
    EvtVarTypeUInt16, EvtVarTypeUInt32, EvtVarTypeUInt64,
};

#[derive(Clone, Debug)]
pub struct EventLogEntry {
    pub time: String,
    pub event_id: u32,
    pub provider: String,
    pub level: u32,
    pub keywords: u64,
    pub summary: String,
}

fn win_error_text(code: u32) -> String {
    let mut buffer = [0u16; 512];
    let length = unsafe {
        FormatMessageW(
            windows_sys::Win32::System::Diagnostics::Debug::FORMAT_MESSAGE_FROM_SYSTEM
                | windows_sys::Win32::System::Diagnostics::Debug::FORMAT_MESSAGE_IGNORE_INSERTS,
            ptr::null(),
            code,
            0,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            ptr::null(),
        )
    };
    if length > 0 {
        let text = String::from_utf16_lossy(&buffer[..length as usize]);
        let text = text.trim();
        if !text.is_empty() {
            return text.to_owned();
        }
    }
    format!("Windows 错误 {code}")
}

fn decode_ptr_string(value: *const u16) -> String {
    if value.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while unsafe { *value.add(len) } != 0 && len < 32_768 {
        len += 1;
    }
    let units = unsafe { std::slice::from_raw_parts(value, len) };
    String::from_utf16_lossy(units)
}

/// Holds the buffer returned by `EvtRender` because string pointers inside
/// `EVT_VARIANT` values point into this same buffer. Must stay alive while
/// any variant or string is being read.
struct RenderedValues {
    buffer: Vec<u64>,
    actual: usize,
}

impl RenderedValues {
    fn variant(&self, id: i32) -> Option<EVT_VARIANT> {
        let index = usize::try_from(id).ok()?;
        if index >= self.actual {
            return None;
        }
        let base = self.buffer.as_ptr().cast::<EVT_VARIANT>();
        Some(unsafe { ptr::read_unaligned(base.add(index)) })
    }

    fn len(&self) -> usize {
        self.actual
    }
}

fn render_values(context: EVT_HANDLE, event: EVT_HANDLE) -> Option<RenderedValues> {
    let mut used = 0u32;
    let mut count = 0u32;
    let first = unsafe {
        EvtRender(
            context,
            event,
            EvtRenderEventValues,
            0,
            ptr::null_mut(),
            &mut used,
            &mut count,
        )
    };
    if first != 0 || used == 0 {
        return None;
    }
    let variants = (used as usize).div_ceil(size_of::<EVT_VARIANT>());
    let mut buffer = vec![0u64; (variants * size_of::<EVT_VARIANT>()).div_ceil(8)];
    let ok = unsafe {
        EvtRender(
            context,
            event,
            EvtRenderEventValues,
            (buffer.len() * size_of::<u64>()) as u32,
            buffer.as_mut_ptr().cast(),
            &mut used,
            &mut count,
        )
    };
    if ok == 0 {
        return None;
    }
    let actual = (used as usize / size_of::<EVT_VARIANT>()).min(count as usize);
    Some(RenderedValues { buffer, actual })
}

fn variant_string(value: &EVT_VARIANT) -> Option<String> {
    let kind = value.Type & 0x7F;
    if kind == EvtVarTypeString as u32 {
        Some(decode_ptr_string(unsafe { value.Anonymous.StringVal }))
    } else {
        None
    }
}

fn variant_strings(value: &EVT_VARIANT) -> Vec<String> {
    let kind = value.Type & 0x7F;
    if kind != EvtVarTypeString as u32 {
        return Vec::new();
    }
    if (value.Type & EVT_VARIANT_TYPE_ARRAY) != 0 {
        let pointer = unsafe { value.Anonymous.StringArr };
        if pointer.is_null() {
            return Vec::new();
        }
        (0..value.Count as usize)
            .map(|index| decode_ptr_string(unsafe { *pointer.add(index) }))
            .filter(|text| !text.trim().is_empty())
            .collect()
    } else {
        variant_string(value)
            .filter(|text| !text.trim().is_empty())
            .into_iter()
            .collect()
    }
}

fn render_context_strings(context: EVT_HANDLE, event: EVT_HANDLE) -> Vec<String> {
    if context == 0 {
        return Vec::new();
    }
    let Some(values) = render_values(context, event) else {
        return Vec::new();
    };
    let mut strings = Vec::new();
    for index in 0..values.len() {
        if let Some(value) = values.variant(index as i32) {
            strings.extend(variant_strings(&value));
        }
    }
    strings
}

fn variant_u64(value: &EVT_VARIANT) -> Option<u64> {
    let kind = (value.Type & 0x7F) as i32;
    unsafe {
        match kind {
            EvtVarTypeByte => Some(u64::from(value.Anonymous.ByteVal)),
            EvtVarTypeUInt16 => Some(u64::from(value.Anonymous.UInt16Val)),
            EvtVarTypeUInt32 => Some(u64::from(value.Anonymous.UInt32Val)),
            EvtVarTypeUInt64 => Some(value.Anonymous.UInt64Val),
            EvtVarTypeFileTime => Some(value.Anonymous.FileTimeVal),
            EvtVarTypeNull => None,
            _ => Some(value.Anonymous.UInt64Val),
        }
    }
}

fn format_event_message(event: EVT_HANDLE) -> String {
    let mut used = 0u32;
    let first = unsafe {
        EvtFormatMessage(
            0,
            event,
            0,
            0,
            ptr::null(),
            EvtFormatMessageEvent,
            0,
            ptr::null_mut(),
            &mut used,
        )
    };
    if first != 0 || used == 0 || unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return String::new();
    }
    let mut buffer = vec![0u16; (used as usize).div_ceil(2) + 1];
    let ok = unsafe {
        EvtFormatMessage(
            0,
            event,
            0,
            0,
            ptr::null(),
            EvtFormatMessageEvent,
            buffer.len() as u32,
            buffer.as_mut_ptr(),
            &mut used,
        )
    };
    if ok == 0 {
        return String::new();
    }
    let len = (used as usize).min(buffer.len());
    let text = String::from_utf16_lossy(&buffer[..len]);
    text.trim_matches('\0').trim().to_owned()
}

fn render_event_entry(
    context: EVT_HANDLE,
    data_context: EVT_HANDLE,
    event: EVT_HANDLE,
) -> Option<EventLogEntry> {
    let values = render_values(context, event)?;
    let variant = |id: i32| values.variant(id);
    let event_id = variant(EvtSystemEventID)
        .and_then(|value| variant_u64(&value))
        .unwrap_or(0) as u32;
    let provider = variant(EvtSystemProviderName)
        .and_then(|value| variant_string(&value))
        .unwrap_or_default();
    let ticks = variant(EvtSystemTimeCreated)
        .and_then(|value| variant_u64(&value))
        .unwrap_or(0);
    let time = if ticks == 0 {
        "-".to_owned()
    } else {
        crate::windows::format_local_filetime_dash(ticks)
    };
    let level = variant(EvtSystemLevel)
        .and_then(|value| variant_u64(&value))
        .unwrap_or(0) as u32;
    let keywords = variant(EvtSystemKeywords)
        .and_then(|value| variant_u64(&value))
        .unwrap_or(0);
    let mut summary = format_event_message(event);
    if summary.is_empty() {
        summary = render_context_strings(data_context, event).join("; ");
    }
    Some(EventLogEntry {
        time,
        event_id,
        provider,
        level,
        keywords,
        summary,
    })
}

fn event_log_error(api: &'static str, code: u32) -> BackendError {
    // Preserve the Win32 code so access denied on the Security channel reaches the
    // elevation/admin-hint pipeline instead of becoming an opaque generic error.
    BackendError::Win32 { api, code }
}

pub fn query_channel(
    channel: &str,
    query: &str,
    limit: usize,
) -> Result<Vec<EventLogEntry>, BackendError> {
    let channel_w = super::super::wide(channel);
    let query_w = super::super::wide(query);
    let result = unsafe {
        EvtQuery(
            0,
            channel_w.as_ptr(),
            query_w.as_ptr(),
            EvtQueryChannelPath | EvtQueryReverseDirection,
        )
    };
    if result == 0 {
        let code = unsafe { GetLastError() };
        log::warn!("打开 {channel} 日志失败：{}", win_error_text(code));
        return Err(event_log_error("EvtQuery", code));
    }
    let context = unsafe { EvtCreateRenderContext(0, ptr::null(), EvtRenderContextSystem) };
    if context == 0 {
        let code = unsafe { GetLastError() };
        unsafe { EvtClose(result) };
        log::warn!("创建事件渲染上下文失败：{}", win_error_text(code));
        return Err(event_log_error("EvtCreateRenderContext", code));
    }
    let data_path = super::super::wide("Event/EventData/Data");
    let data_context = unsafe { EvtCreateRenderContext(1, &data_path.as_ptr(), 0) };
    let mut entries = Vec::new();
    let mut batch = [0isize; 32];
    while entries.len() < limit {
        let mut returned = 0u32;
        let ok = unsafe {
            EvtNext(
                result,
                batch.len() as u32,
                batch.as_mut_ptr(),
                1000,
                0,
                &mut returned,
            )
        };
        if ok == 0 {
            let code = unsafe { GetLastError() };
            if code == ERROR_NO_MORE_ITEMS {
                break;
            }
            unsafe {
                if data_context != 0 {
                    EvtClose(data_context);
                }
                EvtClose(context);
                EvtClose(result);
            }
            log::warn!("读取 {channel} 日志失败：{}", win_error_text(code));
            return Err(event_log_error("EvtNext", code));
        }
        if returned == 0 {
            break;
        }
        for event in batch.iter().take(returned as usize) {
            if let Some(entry) = render_event_entry(context, data_context, *event) {
                entries.push(entry);
            }
            unsafe {
                EvtClose(*event);
            }
            if entries.len() >= limit {
                break;
            }
        }
    }
    unsafe {
        if data_context != 0 {
            EvtClose(data_context);
        }
        EvtClose(context);
        EvtClose(result);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_log_access_denied_requests_elevation() {
        let error: crate::application::error::AppError = event_log_error("EvtQuery", 5).into();
        assert!(error.requires_elevation());
        assert!(error.is_access_denied());
    }
}
