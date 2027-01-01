//! 主窗口消息子类化：托盘图标与右键托盘菜单。

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, Ordering};

use crate::services::background::Wake;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallWindowProcW, CreatePopupMenu, DefWindowProcW, DestroyMenu, GWLP_WNDPROC,
    GetCursorPos, LoadIconW, MF_SEPARATOR, MF_STRING, PostMessageW, RegisterWindowMessageW,
    SetForegroundWindow, SetWindowLongPtrW, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    WM_CONTEXTMENU, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDPROC,
};

const TRAY_ID: u32 = 1;
const TRAY_CALLBACK: u32 = 0x8000 + 0x23;

#[derive(Clone, Debug)]
pub enum AppMessage {
    ShowMain,
    Exit,
}

thread_local! {
    static WAKE: RefCell<Option<Wake>> = RefCell::new(None);
    static PENDING: RefCell<VecDeque<AppMessage>> = const { RefCell::new(VecDeque::new()) };
    static INSTALLED_HWND: Cell<isize> = const { Cell::new(0) };
    static TRAY_HWND: Cell<isize> = const { Cell::new(0) };
    static TRAY_ICON: Cell<isize> = const { Cell::new(0) };
    static TRAY_WANTED: Cell<bool> = const { Cell::new(false) };
    static TRAY_ADDED: Cell<bool> = const { Cell::new(false) };
}

static PREVIOUS_WNDPROC: AtomicIsize = AtomicIsize::new(0);

fn taskbar_created_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| {
        let name = super::super::wide("TaskbarCreated");
        unsafe { RegisterWindowMessageW(name.as_ptr()) }
    })
}

fn wake_ui() {
    WAKE.with(|slot| {
        if let Some(wake) = slot.borrow().as_ref() {
            wake();
        }
    });
}

fn push_message(message: AppMessage) {
    PENDING.with(|queue| queue.borrow_mut().push_back(message));
    wake_ui();
}

fn int_resource(id: usize) -> *const u16 {
    std::ptr::without_provenance(id)
}

fn copy_utf16(destination: &mut [u16], text: &str) {
    destination.fill(0);
    let limit = destination.len().saturating_sub(1);
    let mut units = text.encode_utf16();
    for slot in destination.iter_mut().take(limit) {
        match units.next() {
            Some(unit) => *slot = unit,
            None => break,
        }
    }
}

fn ensure_tray_icon() -> isize {
    let cached = TRAY_ICON.with(Cell::get);
    if cached != 0 {
        return cached;
    }
    let icon = unsafe {
        let module = GetModuleHandleW(ptr::null());
        let mut icon = LoadIconW(module, int_resource(1));
        if icon.is_null() {
            icon = LoadIconW(ptr::null_mut(), int_resource(32512));
        }
        icon as isize
    };
    TRAY_ICON.with(|slot| slot.set(icon));
    icon
}

fn tray_data(hwnd: isize) -> NOTIFYICONDATAW {
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd as HWND,
        uID: TRAY_ID,
        uFlags: NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: TRAY_CALLBACK,
        ..Default::default()
    };
    let icon = ensure_tray_icon();
    if icon != 0 {
        data.hIcon = icon as _;
        data.uFlags |= NIF_ICON;
    }
    copy_utf16(
        &mut data.szTip,
        crate::windows::system::stealth::hidden_title().unwrap_or("OpenSysView"),
    );
    data
}

fn add_tray_icon() {
    let hwnd = TRAY_HWND.with(Cell::get);
    if hwnd == 0 || TRAY_ADDED.with(Cell::get) {
        return;
    }
    let data = tray_data(hwnd);
    let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &data) } != 0;
    TRAY_ADDED.with(|slot| slot.set(ok));
    if !ok {
        log::warn!("Failed to add tray icon");
    }
}

fn remove_tray_icon() {
    if !TRAY_ADDED.with(Cell::get) {
        return;
    }
    let hwnd = TRAY_HWND.with(Cell::get);
    if hwnd != 0 {
        let data = tray_data(hwnd);
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &data);
        }
    }
    TRAY_ADDED.with(|slot| slot.set(false));
}

/// 安装主窗口消息子类；重复调用只更新唤醒函数。必须早于管理员拖放子类安装。
pub fn install(hwnd: isize, wake: Option<Wake>) {
    if hwnd == 0 {
        return;
    }
    WAKE.with(|slot| *slot.borrow_mut() = wake);
    TRAY_HWND.with(|slot| slot.set(hwnd));
    let already = INSTALLED_HWND.with(|slot| slot.get() == hwnd);
    if already {
        return;
    }
    let handle = hwnd as HWND;
    unsafe {
        let previous = SetWindowLongPtrW(
            handle,
            GWLP_WNDPROC,
            window_proc as *const () as usize as isize,
        );
        if previous == 0 {
            log::warn!("Failed to subclass main window for tray");
            return;
        }
        PREVIOUS_WNDPROC.store(previous, Ordering::Release);
    }
    INSTALLED_HWND.with(|slot| slot.set(hwnd));
    if TRAY_WANTED.with(Cell::get) {
        add_tray_icon();
    }
}

pub fn set_tray_visible(visible: bool) {
    TRAY_WANTED.with(|slot| slot.set(visible));
    if visible {
        add_tray_icon();
    } else {
        remove_tray_icon();
    }
}

pub fn take_messages() -> Vec<AppMessage> {
    PENDING.with(|queue| queue.borrow_mut().drain(..).collect())
}

fn show_tray_menu(hwnd: HWND) {
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let show_label = super::super::wide(cpui::t!("tray_show_window").to_string());
        let exit_label = super::super::wide(cpui::t!("tray_exit").to_string());
        AppendMenuW(menu, MF_STRING, 1, show_label.as_ptr());
        AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
        AppendMenuW(menu, MF_STRING, 2, exit_label.as_ptr());
        let mut point = POINT::default();
        GetCursorPos(&mut point);
        SetForegroundWindow(hwnd);
        let command = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            hwnd,
            ptr::null(),
        ) as usize;
        PostMessageW(hwnd, WM_NULL, 0, 0);
        DestroyMenu(menu);
        match command {
            1 => push_message(AppMessage::ShowMain),
            2 => push_message(AppMessage::Exit),
            _ => {}
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == taskbar_created_message() {
        TRAY_ADDED.with(|slot| slot.set(false));
        if TRAY_WANTED.with(Cell::get) {
            add_tray_icon();
        }
        return 0;
    }
    if message == TRAY_CALLBACK {
        let event = lparam as u32;
        match event {
            WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                push_message(AppMessage::ShowMain);
            }
            WM_RBUTTONUP | WM_CONTEXTMENU => show_tray_menu(hwnd),
            _ => {}
        }
        return 0;
    }
    let previous = PREVIOUS_WNDPROC.load(Ordering::Acquire);
    if previous != 0 {
        let proc: WNDPROC = unsafe { std::mem::transmute(previous) };
        unsafe { CallWindowProcW(proc, hwnd, message, wparam, lparam) }
    } else {
        unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
    }
}
