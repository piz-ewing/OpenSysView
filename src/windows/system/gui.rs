//! GUI 管理：全部窗口（顶层及其子窗口）列表与全局 Atom 表（普通权限用户态 API）。

use crate::application::error::BackendError;
use crate::domain::process_details::WindowInfo;
use crate::windows::wide;
use std::collections::{HashMap, HashSet};
use windows_sys::Win32::Foundation::{HWND, LPARAM};
use windows_sys::Win32::System::DataExchange::{
    GlobalAddAtomW, GlobalDeleteAtom, GlobalGetAtomNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, EnumWindows, GCLP_WNDPROC, GWL_EXSTYLE, GWL_STYLE, GWLP_WNDPROC,
    GetClassLongPtrW, GetClassNameW, GetForegroundWindow, GetParent, GetWindowLongPtrW,
    GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindow, IsWindowVisible,
};

pub(crate) fn process_path(pid: u32) -> String {
    if pid == 0 {
        return "-".into();
    }
    crate::windows::process::process_ops::process_path(pid).unwrap_or_else(|_| "-".into())
}

pub fn window_process_id(hwnd: u64) -> Option<u32> {
    if hwnd == 0 {
        return None;
    }
    let mut pid = 0u32;
    let tid = unsafe { GetWindowThreadProcessId(hwnd as HWND, &mut pid) };
    if tid == 0 || pid == 0 {
        None
    } else {
        Some(pid)
    }
}

pub(crate) fn window_title_and_class(hwnd: u64) -> (String, String) {
    if hwnd == 0 || unsafe { IsWindow(hwnd as HWND) } == 0 {
        return (String::new(), String::new());
    }
    let target = hwnd as HWND;
    let mut title_buf = [0u16; 512];
    let title_len =
        unsafe { GetWindowTextW(target, title_buf.as_mut_ptr(), title_buf.len() as i32) };
    let title_len = (title_len.max(0) as usize).min(title_buf.len());
    let title = if title_len > 0 {
        String::from_utf16_lossy(&title_buf[..title_len])
    } else {
        String::new()
    };
    let mut class_buf = [0u16; 256];
    let class_len =
        unsafe { GetClassNameW(target, class_buf.as_mut_ptr(), class_buf.len() as i32) };
    let class_len = (class_len.max(0) as usize).min(class_buf.len());
    let class = if class_len > 0 {
        String::from_utf16_lossy(&class_buf[..class_len])
    } else {
        String::new()
    };
    (title, class)
}

pub(crate) fn window_proc(hwnd: HWND) -> u64 {
    let proc = unsafe { GetWindowLongPtrW(hwnd, GWLP_WNDPROC) } as usize as u64;
    if proc != 0 {
        proc
    } else {
        unsafe { GetClassLongPtrW(hwnd, GCLP_WNDPROC) as u64 }
    }
}

pub(crate) fn query_window_fields(
    hwnd: HWND,
) -> (String, String, bool, u64, u64, u32, u32, u32, u32) {
    let mut title_buf = [0u16; 512];
    let title_len = unsafe { GetWindowTextW(hwnd, title_buf.as_mut_ptr(), title_buf.len() as i32) };
    let title = if title_len > 0 {
        String::from_utf16_lossy(&title_buf[..title_len as usize])
    } else {
        String::new()
    };
    let mut class_buf = [0u16; 256];
    let class_len = unsafe { GetClassNameW(hwnd, class_buf.as_mut_ptr(), class_buf.len() as i32) };
    let class = if class_len > 0 {
        String::from_utf16_lossy(&class_buf[..class_len as usize])
    } else {
        String::new()
    };
    let visible = unsafe { IsWindowVisible(hwnd) } != 0;
    let wndproc = window_proc(hwnd);
    let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) } as u32;
    let exstyle = unsafe { GetWindowLongPtrW(hwnd, GWL_EXSTYLE) } as u32;
    let parent = unsafe { GetParent(hwnd) } as usize as u64;
    let mut pid = 0u32;
    let tid = unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
    (
        title, class, visible, wndproc, parent, pid, tid, style, exstyle,
    )
}

pub fn window_info(hwnd: u64) -> Option<WindowInfo> {
    if hwnd == 0 || unsafe { IsWindow(hwnd as HWND) } == 0 {
        return None;
    }
    let (title, class, _visible, wndproc, _parent, pid, _tid, style, exstyle) =
        query_window_fields(hwnd as HWND);
    Some(WindowInfo {
        hwnd,
        pid,
        title,
        class,
        wndproc,
        path: process_path(pid),
        style,
        exstyle,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct WindowState {
    pub visible: bool,
    pub minimized: bool,
    pub foreground: bool,
    pub parent: u64,
    pub tid: u32,
}

pub fn window_state(hwnd: u64) -> Option<WindowState> {
    if hwnd == 0 || unsafe { IsWindow(hwnd as HWND) } == 0 {
        return None;
    }
    let target = hwnd as HWND;
    let mut pid = 0u32;
    let tid = unsafe { GetWindowThreadProcessId(target, &mut pid) };
    Some(WindowState {
        visible: unsafe { IsWindowVisible(target) } != 0,
        minimized: unsafe { IsIconic(target) } != 0,
        foreground: unsafe { GetForegroundWindow() } == target,
        parent: unsafe { GetParent(target) } as usize as u64,
        tid,
    })
}

pub fn is_foreground(hwnd: u64) -> bool {
    hwnd != 0 && unsafe { GetForegroundWindow() } == hwnd as HWND
}

struct WindowCollector {
    rows: Vec<Vec<String>>,
    paths: HashMap<u32, String>,
    seen: HashSet<usize>,
}

fn push_window_row(collector: &mut WindowCollector, hwnd: HWND) {
    if !collector.seen.insert(hwnd as usize) {
        return;
    }
    let (title, class, visible, wndproc, parent, pid, tid, _style, _exstyle) =
        query_window_fields(hwnd);
    let path = collector
        .paths
        .entry(pid)
        .or_insert_with(|| process_path(pid))
        .clone();
    let hwnd_value = hwnd as usize as u64;
    collector.rows.push(vec![
        format!("0x{:08X}", hwnd_value),
        if title.is_empty() { "-".into() } else { title },
        if class.is_empty() { "-".into() } else { class },
        if visible { "+".into() } else { "-".into() },
        if wndproc == 0 {
            "-".into()
        } else {
            format!("0x{wndproc:X}")
        },
        if parent == 0 {
            "-".into()
        } else {
            format!("0x{:08X}", parent)
        },
        pid.to_string(),
        tid.to_string(),
        path,
    ]);
}

unsafe extern "system" fn collect_window_proc(
    hwnd: HWND,
    lparam: LPARAM,
) -> windows_sys::core::BOOL {
    let list = unsafe { &mut *(lparam as *mut Vec<HWND>) };
    list.push(hwnd);
    1
}

pub fn windows() -> Vec<Vec<String>> {
    let mut top_level = Vec::new();
    unsafe {
        EnumWindows(
            Some(collect_window_proc),
            &mut top_level as *mut Vec<HWND> as LPARAM,
        );
    }
    let mut collector = WindowCollector {
        rows: Vec::new(),
        paths: HashMap::new(),
        seen: HashSet::new(),
    };
    for top in top_level {
        push_window_row(&mut collector, top);
        let mut children = Vec::new();
        unsafe {
            EnumChildWindows(
                top,
                Some(collect_window_proc),
                &mut children as *mut Vec<HWND> as LPARAM,
            );
        }
        for child in children {
            push_window_row(&mut collector, child);
        }
    }
    collector.rows
}

pub fn atoms() -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut buffer = vec![0u16; 512];
    for atom in 0xC000u16..=0xFFFF {
        let length = unsafe { GlobalGetAtomNameW(atom, buffer.as_mut_ptr(), buffer.len() as i32) };
        if length > 0 {
            let name = String::from_utf16_lossy(&buffer[..length as usize]);
            rows.push(vec![
                format!("0x{atom:x}"),
                name,
                "-".into(),
                "0x0001".into(),
            ]);
        }
    }
    rows
}

pub fn add_atom(name: &str) -> Result<u16, BackendError> {
    let name = wide(name);
    let atom = unsafe { GlobalAddAtomW(name.as_ptr()) };
    if atom == 0 {
        Err(BackendError::last_os("Win32"))
    } else {
        Ok(atom)
    }
}

pub fn delete_atom(atom: u16) -> Result<(), BackendError> {
    if unsafe { GlobalDeleteAtom(atom) } == 0 {
        Ok(())
    } else {
        Err(BackendError::last_os("Win32"))
    }
}
