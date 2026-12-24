//! Windows 窗口定位/枚举相关 API 封装。
use super::super::wide;
use crate::application::error::BackendError;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, GetLastError, HWND, POINT, RECT, SetLastError,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTOPRIMARY, MONITORINFO,
    MonitorFromPoint, MonitorFromWindow,
};
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, DPI_AWARENESS_PER_MONITOR_AWARE,
    GetAwarenessFromDpiAwarenessContext, GetDpiForSystem, GetThreadDpiAwarenessContext,
    SetProcessDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::EnableWindow;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BringWindowToTop, GWL_EXSTYLE, GWL_STYLE, GetSystemMetrics, GetWindowLongPtrW, GetWindowRect,
    HWND_NOTOPMOST, HWND_TOPMOST, IsIconic, IsWindow, LWA_ALPHA, PostMessageW, SM_CXPADDEDBORDER,
    SM_CYCAPTION, SM_CYSIZEFRAME, SMTO_ABORTIFHUNG, SW_HIDE, SW_MAXIMIZE, SW_MINIMIZE, SW_RESTORE,
    SW_SHOW, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    SendMessageTimeoutW, SetForegroundWindow, SetLayeredWindowAttributes, SetWindowLongPtrW,
    SetWindowPos, ShowWindow, ShowWindowAsync, WM_CLOSE, WM_SETTEXT, WS_EX_LAYERED, WS_EX_TOPMOST,
};

fn ensure_dpi_aware() {
    // 进程尚未创建窗口时默认是 DPI 不感知的；提前声明后 GetDpiForSystem 与
    // GetMonitorInfoW 才会返回真实的缩放比例和物理坐标。
    // 进程 DPI 感知只能成功设置一次；CPUI/系统清单可能已设置，因此只尝试一次并忽略“已设置”。
    static DPI_AWARENESS_INIT: std::sync::Once = std::sync::Once::new();
    DPI_AWARENESS_INIT.call_once(|| unsafe {
        let current = GetThreadDpiAwarenessContext();
        if GetAwarenessFromDpiAwarenessContext(current) == DPI_AWARENESS_PER_MONITOR_AWARE {
            return;
        }
        if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(ERROR_ACCESS_DENIED as i32) {
                log::warn!("SetProcessDpiAwarenessContext 失败：{error}");
            }
        }
    });
}

/// 主显示器工作区（排除任务栏）的逻辑像素尺寸。
pub fn primary_work_area_logical() -> Option<(f32, f32)> {
    ensure_dpi_aware();
    unsafe {
        let monitor = MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY);
        if monitor.is_null() {
            return None;
        }
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return None;
        }
        let dpi = GetDpiForSystem();
        let scale = if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 };
        let width = (info.rcWork.right - info.rcWork.left) as f32 / scale;
        let height = (info.rcWork.bottom - info.rcWork.top) as f32 / scale;
        (width > 0.0 && height > 0.0).then_some((width, height))
    }
}

/// 设置窗口不透明度（10–100）；100 表示完全显示。
pub fn set_window_opacity(hwnd: isize, opacity_percent: u8) {
    let handle = hwnd as HWND;
    unsafe {
        let style = GetWindowLongPtrW(handle, GWL_EXSTYLE);
        let layered = style & WS_EX_LAYERED as isize != 0;
        if opacity_percent >= 100 {
            if layered {
                SetLayeredWindowAttributes(handle, 0, 255, LWA_ALPHA);
            }
            return;
        }
        if !layered {
            SetWindowLongPtrW(handle, GWL_EXSTYLE, style | WS_EX_LAYERED as isize);
        }
        let alpha = ((u32::from(opacity_percent) * 255 + 50) / 100) as u8;
        SetLayeredWindowAttributes(handle, 0, alpha, LWA_ALPHA);
    }
}

/// 标准窗口层叠步长（逻辑像素）：标题栏高度加窗口边框厚度，跟随系统 DPI。
pub fn cascade_step_logical() -> f32 {
    ensure_dpi_aware();
    unsafe {
        let dpi = GetDpiForSystem();
        let scale = if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 };
        let caption = GetSystemMetrics(SM_CYCAPTION).max(0) as f32;
        let frame = (GetSystemMetrics(SM_CYSIZEFRAME).max(0)
            + GetSystemMetrics(SM_CXPADDEDBORDER).max(0)) as f32;
        ((caption + frame) / scale).max(1.0)
    }
}

/// 将已保存的窗口尺寸限制在当前主显示器工作区内。
pub fn clamp_to_work_area(width: f32, height: f32) -> (f32, f32) {
    let Some((work_w, work_h)) = primary_work_area_logical() else {
        return (width, height);
    };
    (
        width.min((work_w - 16.0).max(320.0)).max(320.0),
        height.min((work_h - 16.0).max(200.0)).max(200.0),
    )
}

/// 把期望的默认窗口尺寸限制在主显示器工作区内，保持宽高比。
pub fn fit_to_work_area(width: f32, height: f32) -> (f32, f32) {
    let Some((work_w, work_h)) = primary_work_area_logical() else {
        return (width, height);
    };
    let fit = ((work_w * 0.90) / width)
        .min((work_h * 0.88) / height)
        .min(1.0);
    (width * fit, height * fit)
}

fn last_window_error() -> BackendError {
    BackendError::last_os("Win32")
}

fn valid_window(hwnd: u64) -> Result<HWND, BackendError> {
    if hwnd == 0 {
        return Err(BackendError::other("窗口句柄无效"));
    }
    let handle = hwnd as HWND;
    if unsafe { IsWindow(handle) } == 0 {
        return Err(BackendError::other("窗口不存在或已关闭"));
    }
    Ok(handle)
}

pub fn show_window(hwnd: u64, visible: bool) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    let command = if visible { SW_SHOW } else { SW_HIDE };
    // ShowWindowAsync 返回的是窗口先前是否可见（0 表示之前隐藏），不代表失败。
    unsafe {
        ShowWindowAsync(handle, command);
    }
    Ok(())
}

pub fn close_window(hwnd: u64) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    if unsafe { PostMessageW(handle, WM_CLOSE, 0, 0) } == 0 {
        Err(last_window_error())
    } else {
        Ok(())
    }
}

pub fn activate_window(hwnd: u64) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    unsafe {
        EnableWindow(handle, 1);
        if IsIconic(handle) != 0 {
            ShowWindow(handle, SW_RESTORE);
        } else {
            ShowWindow(handle, SW_SHOW);
        }
        SetForegroundWindow(handle);
        BringWindowToTop(handle);
    }
    Ok(())
}

pub fn show_window_command(hwnd: u64, command: i32) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    // ShowWindowAsync 返回的是窗口先前是否可见（0 表示之前隐藏），不代表失败。
    unsafe {
        ShowWindowAsync(handle, command);
    }
    Ok(())
}

pub fn minimize_window(hwnd: u64) -> Result<(), BackendError> {
    show_window_command(hwnd, SW_MINIMIZE)
}

pub fn maximize_window(hwnd: u64) -> Result<(), BackendError> {
    show_window_command(hwnd, SW_MAXIMIZE)
}

pub fn restore_window(hwnd: u64) -> Result<(), BackendError> {
    show_window_command(hwnd, SW_RESTORE)
}

pub fn freeze_window(hwnd: u64) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    unsafe {
        EnableWindow(handle, 0);
    }
    Ok(())
}

pub fn set_topmost(hwnd: u64, topmost: bool) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    let insert_after = if topmost {
        HWND_TOPMOST
    } else {
        HWND_NOTOPMOST
    };
    if unsafe {
        SetWindowPos(
            handle,
            insert_after,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE,
        )
    } == 0
    {
        Err(last_window_error())
    } else {
        Ok(())
    }
}

pub fn move_window_offscreen(hwnd: u64) -> Result<(i32, i32), BackendError> {
    let handle = valid_window(hwnd)?;
    let mut rect = RECT::default();
    if unsafe { GetWindowRect(handle, &mut rect) } == 0 {
        return Err(last_window_error());
    }
    if unsafe {
        SetWindowPos(
            handle,
            std::ptr::null_mut(),
            -32000,
            -32000,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        )
    } == 0
    {
        Err(last_window_error())
    } else {
        Ok((rect.left, rect.top))
    }
}

pub fn move_window_onscreen(hwnd: u64, saved: Option<(i32, i32)>) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    let (x, y) = if let Some(position) = saved {
        position
    } else {
        let mut rect = RECT::default();
        if unsafe { GetWindowRect(handle, &mut rect) } == 0 {
            return Err(last_window_error());
        }
        let monitor = unsafe { MonitorFromWindow(handle, MONITOR_DEFAULTTONEAREST) };
        let mut info = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if !monitor.is_null() && unsafe { GetMonitorInfoW(monitor, &mut info) } != 0 {
            let width = rect.right - rect.left;
            let height = rect.bottom - rect.top;
            let work = info.rcWork;
            (
                work.left + ((work.right - work.left - width) / 2).max(0),
                work.top + ((work.bottom - work.top - height) / 2).max(0),
            )
        } else {
            (0, 0)
        }
    };
    if unsafe {
        SetWindowPos(
            handle,
            std::ptr::null_mut(),
            x,
            y,
            0,
            0,
            SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
        )
    } == 0
    {
        Err(last_window_error())
    } else {
        Ok(())
    }
}

pub fn set_window_text(hwnd: u64, text: &str) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    let wide_text = wide(text);
    let mut result: usize = 0;
    let ok = unsafe {
        SendMessageTimeoutW(
            handle,
            WM_SETTEXT,
            0,
            wide_text.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            1000,
            &mut result,
        )
    };
    if ok == 0 {
        Err(last_window_error())
    } else {
        Ok(())
    }
}

pub fn window_style_flags() -> Vec<(u32, &'static str)> {
    vec![
        (0x8000_0000, "WS_POPUP"),
        (0x4000_0000, "WS_CHILD"),
        (0x2000_0000, "WS_MINIMIZE"),
        (0x1000_0000, "WS_VISIBLE"),
        (0x0800_0000, "WS_DISABLED"),
        (0x0400_0000, "WS_CLIPSIBLINGS"),
        (0x0200_0000, "WS_CLIPCHILDREN"),
        (0x0100_0000, "WS_MAXIMIZE"),
        (0x0080_0000, "WS_BORDER"),
        (0x0040_0000, "WS_DLGFRAME"),
        (0x0020_0000, "WS_VSCROLL"),
        (0x0010_0000, "WS_HSCROLL"),
        (0x0008_0000, "WS_SYSMENU"),
        (0x0004_0000, "WS_THICKFRAME"),
        (0x0002_0000, "WS_MINIMIZEBOX"),
        (0x0001_0000, "WS_MAXIMIZEBOX"),
    ]
}

pub fn window_exstyle_flags() -> Vec<(u32, &'static str)> {
    vec![
        (0x0000_0001, "WS_EX_DLGMODALFRAME"),
        (0x0000_0004, "WS_EX_NOPARENTNOTIFY"),
        (0x0000_0008, "WS_EX_TOPMOST"),
        (0x0000_0010, "WS_EX_ACCEPTFILES"),
        (0x0000_0020, "WS_EX_TRANSPARENT"),
        (0x0000_0040, "WS_EX_MDICHILD"),
        (0x0000_0080, "WS_EX_TOOLWINDOW"),
        (0x0000_0100, "WS_EX_WINDOWEDGE"),
        (0x0000_0200, "WS_EX_CLIENTEDGE"),
        (0x0000_0400, "WS_EX_CONTEXTHELP"),
        (0x0000_1000, "WS_EX_RIGHT"),
        (0x0000_2000, "WS_EX_RTLREADING"),
        (0x0000_4000, "WS_EX_LEFTSCROLLBAR"),
        (0x0001_0000, "WS_EX_CONTROLPARENT"),
        (0x0002_0000, "WS_EX_STATICEDGE"),
        (0x0004_0000, "WS_EX_APPWINDOW"),
        (0x0008_0000, "WS_EX_LAYERED"),
        (0x0010_0000, "WS_EX_NOINHERITLAYOUT"),
        (0x0040_0000, "WS_EX_LAYOUTRTL"),
        (0x0800_0000, "WS_EX_NOACTIVATE"),
    ]
}

pub fn set_window_style(hwnd: u64, style: u32) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    unsafe {
        SetLastError(0);
        let previous = SetWindowLongPtrW(handle, GWL_STYLE, style as isize);
        if previous == 0 && GetLastError() != 0 {
            return Err(last_window_error());
        }
    }
    Ok(())
}

pub fn set_window_exstyle(hwnd: u64, exstyle: u32) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    let topmost = exstyle & WS_EX_TOPMOST != 0;
    let base_exstyle = exstyle & !WS_EX_TOPMOST;
    unsafe {
        let current_topmost = (GetWindowLongPtrW(handle, GWL_EXSTYLE) as u32) & WS_EX_TOPMOST != 0;
        SetLastError(0);
        let previous = SetWindowLongPtrW(handle, GWL_EXSTYLE, base_exstyle as isize);
        if previous == 0 && GetLastError() != 0 {
            return Err(last_window_error());
        }
        // WS_EX_TOPMOST cannot be changed through GWL_EXSTYLE; apply it through
        // SetWindowPos only when the topmost state actually differs.
        let topmost_changed = topmost != current_topmost;
        let (insert_after, flags) = if topmost_changed {
            (
                if topmost {
                    HWND_TOPMOST
                } else {
                    HWND_NOTOPMOST
                },
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            )
        } else {
            (
                std::ptr::null_mut(),
                SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
            )
        };
        if SetWindowPos(handle, insert_after, 0, 0, 0, 0, flags) == 0 {
            return Err(last_window_error());
        }
    }
    Ok(())
}

pub fn refresh_window_frame(hwnd: u64) -> Result<(), BackendError> {
    let handle = valid_window(hwnd)?;
    if unsafe {
        SetWindowPos(
            handle,
            std::ptr::null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
        )
    } == 0
    {
        return Err(last_window_error());
    }
    Ok(())
}
