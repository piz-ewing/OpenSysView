//! 目标窗口定位器：四条置顶边框窗口高亮光标下的窗口，点击确认、Esc 取消。
use super::super::{Handle, wide};
use std::io;
use std::mem::size_of;
use std::process;
use std::ptr;
use std::sync::OnceLock;

use windows_sys::Win32::{
    Foundation::*,
    Graphics::{Dwm::*, Gdi::*},
    System::{LibraryLoader::*, Threading::*},
    UI::{HiDpi::*, Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};

pub enum LocateEvent {
    Active,
    Finished,
    Cancelled,
}

pub struct Locator {
    strips: [HWND; 4],
    pub pid: Option<u32>,
    pub create_time: Option<u64>,
    target: HWND,
    button_down: bool,
    dragging: bool,
    armed: bool,
    has_moved: bool,
    start_cursor: POINT,
    visuals_ready: bool,
    minimized_windows: Vec<HWND>,
    previous_foreground: HWND,
    original_cursor: Option<HCURSOR>,
}

unsafe extern "system" fn collect_own_windows(
    hwnd: HWND,
    lparam: LPARAM,
) -> windows_sys::core::BOOL {
    unsafe {
        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return 1;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != process::id() {
            return 1;
        }
        let mut class = [0u16; 64];
        let length = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
        if length > 0
            && String::from_utf16_lossy(&class[..length as usize]) == "OpenSysView.Locator.Outline"
        {
            return 1;
        }
        let windows = &mut *(lparam as *mut Vec<HWND>);
        windows.push(hwnd);
    }
    1
}

struct DpiScope(DPI_AWARENESS_CONTEXT);

impl DpiScope {
    fn enter() -> Self {
        Self(unsafe { SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) })
    }
}

impl Drop for DpiScope {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                SetThreadDpiAwarenessContext(self.0);
            }
        }
    }
}

fn ensure_outline_class() -> io::Result<()> {
    static REGISTERED: OnceLock<Result<(), u32>> = OnceLock::new();
    let class = wide("OpenSysView.Locator.Outline");
    let registration = REGISTERED.get_or_init(|| unsafe {
        let brush = CreateSolidBrush(0x0000ff);
        let brush_guard = std::mem::DropGuard::new(brush, |brush| {
            DeleteObject(brush as _);
        });
        let definition = WNDCLASSW {
            lpfnWndProc: Some(DefWindowProcW),
            hInstance: GetModuleHandleW(ptr::null()),
            lpszClassName: class.as_ptr(),
            hbrBackground: brush,
            ..Default::default()
        };
        if RegisterClassW(&definition) == 0 {
            let error = GetLastError();
            Err(error)
        } else {
            // 成功注册后窗口类持有画刷，由系统管理其生命周期。
            let _ = std::mem::DropGuard::dismiss(brush_guard);
            Ok(())
        }
    });
    match registration {
        Ok(()) => Ok(()),
        Err(error) => Err(io::Error::from_raw_os_error(*error as i32)),
    }
}

fn create_outline_strip() -> io::Result<HWND> {
    let class = wide("OpenSysView.Locator.Outline");
    let strip = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT,
            class.as_ptr(),
            ptr::null(),
            WS_POPUP | WS_DISABLED,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            GetModuleHandleW(ptr::null()),
            ptr::null(),
        )
    };
    if strip.is_null() {
        Err(io::Error::last_os_error())
    } else {
        Ok(strip)
    }
}

fn target_window_rect(hwnd: HWND) -> Option<RECT> {
    let mut rect = RECT::default();
    let ok = unsafe {
        DwmGetWindowAttribute(
            hwnd,
            DWMWA_EXTENDED_FRAME_BOUNDS as _,
            &mut rect as *mut _ as _,
            size_of::<RECT>() as u32,
        ) >= 0
            || GetWindowRect(hwnd, &mut rect) != 0
    };
    ok.then_some(rect)
}

impl Locator {
    pub fn start() -> io::Result<Self> {
        ensure_outline_class()?;
        let _dpi = DpiScope::enter();
        let mut start_cursor = POINT::default();
        unsafe {
            GetPhysicalCursorPos(&mut start_cursor);
        }
        let mut locator = Self {
            strips: [ptr::null_mut(); 4],
            pid: None,
            create_time: None,
            target: ptr::null_mut(),
            // 由工具栏按下十字星触发；按住拖动松开选择，或单击后进入待点击模式。
            button_down: true,
            dragging: true,
            armed: false,
            has_moved: false,
            start_cursor,
            visuals_ready: false,
            minimized_windows: Vec::new(),
            previous_foreground: ptr::null_mut(),
            original_cursor: None,
        };
        for strip in &mut locator.strips {
            *strip = create_outline_strip()?;
        }
        Ok(locator)
    }

    pub fn poll(&mut self) -> io::Result<LocateEvent> {
        let _dpi = DpiScope::enter();
        self.prepare_visuals();
        unsafe {
            if (GetAsyncKeyState(VK_ESCAPE as i32) as u16 & 0x8000) != 0 {
                self.hide();
                self.restore_visuals();
                self.button_down = false;
                self.dragging = false;
                self.armed = false;
                return Ok(LocateEvent::Cancelled);
            }
            let mut point = POINT::default();
            if GetPhysicalCursorPos(&mut point) == 0 {
                return Err(io::Error::last_os_error());
            }
            if self.dragging && !self.has_moved {
                let dx = point.x - self.start_cursor.x;
                let dy = point.y - self.start_cursor.y;
                if dx * dx + dy * dy > 9 {
                    self.has_moved = true;
                }
            }
            let down = (GetAsyncKeyState(VK_LBUTTON as i32) as u16 & 0x8000) != 0;
            let right = (GetAsyncKeyState(VK_RBUTTON as i32) as u16 & 0x8000) != 0;
            if right {
                self.hide();
                self.restore_visuals();
                self.button_down = false;
                self.dragging = false;
                self.armed = false;
                return Ok(LocateEvent::Cancelled);
            }
            if self.dragging {
                if down {
                    if self.has_moved {
                        self.update_highlight()?;
                    } else {
                        self.hide();
                    }
                    self.set_cross_cursor();
                    return Ok(LocateEvent::Active);
                }
                // 松开鼠标：完成拖动，或从单击切换为待点击模式。
                if self.has_moved {
                    self.hide();
                    self.restore_visuals();
                    self.button_down = false;
                    self.dragging = false;
                    return Ok(if self.pid.is_some() {
                        LocateEvent::Finished
                    } else {
                        LocateEvent::Cancelled
                    });
                }
                self.dragging = false;
                self.armed = true;
                self.button_down = false;
                self.has_moved = false;
                self.pid = None;
                self.create_time = None;
                self.target = ptr::null_mut();
                self.update_highlight()?;
                self.set_cross_cursor();
                return Ok(LocateEvent::Active);
            }
            if self.armed {
                if down {
                    self.update_highlight()?;
                    self.button_down = true;
                    self.set_cross_cursor();
                    return Ok(LocateEvent::Active);
                }
                if self.button_down {
                    self.update_highlight()?;
                    self.button_down = false;
                    if self.pid.is_some() {
                        self.hide();
                        self.restore_visuals();
                        self.armed = false;
                        return Ok(LocateEvent::Finished);
                    }
                    self.set_cross_cursor();
                    return Ok(LocateEvent::Active);
                }
                self.update_highlight()?;
                self.set_cross_cursor();
                return Ok(LocateEvent::Active);
            }
        }
        Ok(LocateEvent::Active)
    }

    unsafe fn set_cross_cursor(&self) {
        // 拖动/待点击期间持续把指针保持为十字形。
        unsafe {
            let cross = LoadCursorW(ptr::null_mut(), IDC_CROSS);
            if !cross.is_null() {
                SetCursor(cross);
            }
        }
    }

    fn prepare_visuals(&mut self) {
        if self.visuals_ready {
            return;
        }
        self.visuals_ready = true;
        unsafe {
            let mut windows = Vec::new();
            EnumWindows(Some(collect_own_windows), &mut windows as *mut _ as isize);
            let foreground = GetForegroundWindow();
            self.previous_foreground = if !foreground.is_null() && windows.contains(&foreground) {
                foreground
            } else {
                ptr::null_mut()
            };
            let mut minimized = Vec::with_capacity(windows.len());
            for hwnd in windows {
                if IsWindow(hwnd) != 0 && IsIconic(hwnd) == 0 {
                    ShowWindow(hwnd, SW_MINIMIZE);
                    minimized.push(hwnd);
                }
            }
            self.minimized_windows = minimized;
            let arrow = LoadCursorW(ptr::null_mut(), IDC_ARROW);
            if !arrow.is_null() {
                let original = CopyIcon(arrow);
                if !original.is_null() {
                    self.original_cursor = Some(original);
                }
            }
            let cross = LoadCursorW(ptr::null_mut(), IDC_CROSS);
            if !cross.is_null() {
                let copy = CopyIcon(cross);
                if !copy.is_null() {
                    SetSystemCursor(copy, OCR_NORMAL);
                }
                SetCursor(cross);
            }
        }
    }

    fn restore_visuals(&mut self) {
        if !self.visuals_ready {
            return;
        }
        self.visuals_ready = false;
        unsafe {
            if let Some(original) = self.original_cursor.take() {
                SetSystemCursor(original, OCR_NORMAL);
            }
            let arrow = LoadCursorW(ptr::null_mut(), IDC_ARROW);
            if !arrow.is_null() {
                SetCursor(arrow);
            }
            let foreground = std::mem::replace(&mut self.previous_foreground, ptr::null_mut());
            let windows = std::mem::take(&mut self.minimized_windows);
            for hwnd in windows {
                if hwnd != foreground && IsWindow(hwnd) != 0 && IsIconic(hwnd) != 0 {
                    ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                }
            }
            if !foreground.is_null() && IsWindow(foreground) != 0 {
                if IsIconic(foreground) != 0 {
                    ShowWindow(foreground, SW_RESTORE);
                }
                force_foreground(foreground);
            }
        }
    }

    fn hide(&self) {
        for strip in &self.strips {
            unsafe {
                ShowWindow(*strip, SW_HIDE);
            }
        }
    }

    fn update_highlight(&mut self) -> io::Result<()> {
        unsafe {
            let mut point = POINT::default();
            if GetPhysicalCursorPos(&mut point) == 0 {
                return Err(io::Error::last_os_error());
            }
            let target = GetAncestor(WindowFromPhysicalPoint(point), GA_ROOT);
            let mut pid = 0;
            GetWindowThreadProcessId(target, &mut pid);
            let mut rect = RECT::default();
            let valid = !target.is_null()
                && pid != 0
                && pid != process::id()
                && IsWindowVisible(target) != 0
                && (DwmGetWindowAttribute(
                    target,
                    DWMWA_EXTENDED_FRAME_BOUNDS as _,
                    &mut rect as *mut _ as _,
                    size_of::<RECT>() as u32,
                ) >= 0
                    || GetWindowRect(target, &mut rect) != 0);
            if !valid {
                self.hide();
                self.pid = None;
                self.create_time = None;
                self.target = ptr::null_mut();
                return Ok(());
            }
            if self.target != target || self.pid != Some(pid) {
                self.create_time = process_creation_time(pid);
                self.target = target;
            }
            self.pid = Some(pid);
            let border = ((GetDpiForWindow(target).max(96) * 2 / 96) as i32).clamp(2, 6);
            let boxes = outline_rects(rect, border);
            for (strip, rect) in self.strips.iter().zip(boxes) {
                SetWindowPos(
                    *strip,
                    HWND_TOPMOST,
                    rect.left,
                    rect.top,
                    rect.right - rect.left,
                    rect.bottom - rect.top,
                    SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
        }
        Ok(())
    }
}

impl Drop for Locator {
    fn drop(&mut self) {
        self.hide();
        self.restore_visuals();
        unsafe {
            for strip in &self.strips {
                if !strip.is_null() {
                    DestroyWindow(*strip);
                }
            }
        }
    }
}

pub struct WindowFlash {
    strips: [HWND; 4],
    target: HWND,
    started: std::time::Instant,
    cycles: u128,
}

impl WindowFlash {
    const ON_MS: u128 = 140;
    const OFF_MS: u128 = 100;
    const CYCLES: u128 = 3;

    pub fn start(hwnd: u64) -> io::Result<Self> {
        Self::start_with_cycles(hwnd, Self::CYCLES as u32)
    }

    /// Starts the outline blink animation for `cycles` on/off periods (at least 1).
    pub fn start_with_cycles(hwnd: u64, cycles: u32) -> io::Result<Self> {
        let cycles = u128::from(cycles.max(1));
        let target = hwnd as HWND;
        if hwnd == 0 || unsafe { IsWindow(target) } == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "window does not exist",
            ));
        }
        ensure_outline_class()?;
        let _dpi = DpiScope::enter();
        let mut flash = Self {
            strips: [ptr::null_mut(); 4],
            target,
            started: std::time::Instant::now(),
            cycles,
        };
        for strip in &mut flash.strips {
            *strip = create_outline_strip()?;
        }
        flash.render(true);
        Ok(flash)
    }

    fn hide(&self) {
        for strip in &self.strips {
            unsafe {
                ShowWindow(*strip, SW_HIDE);
            }
        }
    }

    fn render(&self, visible: bool) {
        if unsafe { IsWindow(self.target) } == 0 {
            self.hide();
            return;
        }
        let Some(rect) = target_window_rect(self.target) else {
            self.hide();
            return;
        };
        let border =
            unsafe { ((GetDpiForWindow(self.target).max(96) * 2 / 96) as i32).clamp(2, 6) };
        let boxes = outline_rects(rect, border);
        for (strip, rect) in self.strips.iter().zip(boxes) {
            unsafe {
                if visible {
                    SetWindowPos(
                        *strip,
                        HWND_TOPMOST,
                        rect.left,
                        rect.top,
                        rect.right - rect.left,
                        rect.bottom - rect.top,
                        SWP_NOACTIVATE | SWP_SHOWWINDOW,
                    );
                } else {
                    ShowWindow(*strip, SW_HIDE);
                }
            }
        }
    }

    /// Advances the blink animation. Returns `true` when it has finished.
    pub fn poll(&mut self) -> bool {
        let _dpi = DpiScope::enter();
        let elapsed = self.started.elapsed().as_millis();
        let total = self.cycles * (Self::ON_MS + Self::OFF_MS);
        if elapsed >= total || unsafe { IsWindow(self.target) } == 0 {
            self.hide();
            return true;
        }
        let phase = elapsed % (Self::ON_MS + Self::OFF_MS);
        self.render(phase < Self::ON_MS);
        false
    }
}

impl Drop for WindowFlash {
    fn drop(&mut self) {
        unsafe {
            for strip in &self.strips {
                if !strip.is_null() {
                    DestroyWindow(*strip);
                }
            }
        }
    }
}

fn force_foreground(hwnd: HWND) {
    unsafe {
        let foreground = GetForegroundWindow();
        let foreground_thread = if foreground.is_null() {
            0
        } else {
            GetWindowThreadProcessId(foreground, ptr::null_mut())
        };
        let current_thread = GetCurrentThreadId();
        let attached = foreground_thread != 0
            && foreground_thread != current_thread
            && AttachThreadInput(current_thread, foreground_thread, 1) != 0;
        BringWindowToTop(hwnd);
        SetForegroundWindow(hwnd);
        if attached {
            AttachThreadInput(current_thread, foreground_thread, 0);
        }
    }
}

fn process_creation_time(pid: u32) -> Option<u64> {
    let process =
        match Handle::new(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) }) {
            Ok(process) => process,
            Err(error) => {
                log::warn!("无法打开进程读取创建时间：{error}");
                return None;
            }
        };
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) } == 0
    {
        return None;
    }
    Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn outline_rects(rect: RECT, border: i32) -> [RECT; 4] {
    [
        RECT {
            bottom: rect.top + border,
            ..rect
        },
        RECT {
            top: rect.bottom - border,
            ..rect
        },
        RECT {
            right: rect.left + border,
            ..rect
        },
        RECT {
            left: rect.right - border,
            ..rect
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outline_rects_cover_four_edges() {
        let rect = RECT {
            left: 10,
            top: 20,
            right: 110,
            bottom: 70,
        };
        let boxes = outline_rects(rect, 2);
        assert_eq!(
            (boxes[0].left, boxes[0].top, boxes[0].right, boxes[0].bottom),
            (10, 20, 110, 22)
        );
        assert_eq!(
            (boxes[1].left, boxes[1].top, boxes[1].right, boxes[1].bottom),
            (10, 68, 110, 70)
        );
        assert_eq!(
            (boxes[2].left, boxes[2].top, boxes[2].right, boxes[2].bottom),
            (10, 20, 12, 70)
        );
        assert_eq!(
            (boxes[3].left, boxes[3].top, boxes[3].right, boxes[3].bottom),
            (108, 20, 110, 70)
        );
    }
}
