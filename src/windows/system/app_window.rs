//! 主窗口消息子类化：托盘图标、右键托盘菜单，以及单实例/右键菜单转发。

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::ptr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, Ordering};

use crate::services::background::Wake;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CallWindowProcW, ChangeWindowMessageFilterEx, CreatePopupMenu, DefWindowProcW,
    DestroyMenu, GWLP_WNDPROC, GetCursorPos, LoadIconW, MF_SEPARATOR, MF_STRING, MSGFLT_ALLOW,
    PostMessageW, RegisterWindowMessageW, SMTO_ABORTIFHUNG, SendMessageTimeoutW,
    SetForegroundWindow, SetWindowLongPtrW, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    WM_CONTEXTMENU, WM_COPYDATA, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WNDPROC,
};

const TRAY_ID: u32 = 1;
const TRAY_CALLBACK: u32 = 0x8000 + 0x23;
const COPYDATA_MAGIC: usize = 0x434c_4f53;

#[derive(Clone, Debug)]
pub enum AppMessage {
    ShowMain,
    Exit,
    CommandLine(Vec<String>),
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

fn activation_message() -> u32 {
    static MESSAGE: OnceLock<u32> = OnceLock::new();
    *MESSAGE.get_or_init(|| {
        let name = super::super::wide("OpenSysView.ShowMainWindow");
        unsafe { RegisterWindowMessageW(name.as_ptr()) }
    })
}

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
        for message in [activation_message(), taskbar_created_message(), WM_COPYDATA] {
            let _ = ChangeWindowMessageFilterEx(handle, message, MSGFLT_ALLOW, ptr::null_mut());
        }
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

/// 通知已有实例显示主窗口。
pub fn post_show(hwnd: isize) -> bool {
    if hwnd == 0 {
        return false;
    }
    unsafe { PostMessageW(hwnd as HWND, activation_message(), 0, 0) != 0 }
}

/// 通过 WM_COPYDATA 把命令行参数发送给已有实例。
pub fn send_command_line(hwnd: isize, args: &[String]) -> bool {
    if hwnd == 0 {
        return false;
    }
    let mut data: Vec<u16> = Vec::new();
    for (index, arg) in args.iter().enumerate() {
        if index > 0 {
            data.push(0);
        }
        data.extend(arg.encode_utf16());
    }
    let mut payload = COPYDATASTRUCT {
        dwData: COPYDATA_MAGIC,
        cbData: (data.len() * std::mem::size_of::<u16>()) as u32,
        lpData: if data.is_empty() {
            ptr::null_mut()
        } else {
            data.as_mut_ptr().cast()
        },
    };
    let mut result = 0usize;
    let ok = unsafe {
        SendMessageTimeoutW(
            hwnd as HWND,
            WM_COPYDATA,
            0,
            &mut payload as *mut _ as LPARAM,
            SMTO_ABORTIFHUNG,
            2000,
            &mut result,
        )
    };
    ok != 0
}

fn decode_command_line(lparam: LPARAM) -> Option<Vec<String>> {
    if lparam == 0 {
        return None;
    }
    let payload = unsafe { &*(lparam as *const COPYDATASTRUCT) };
    if payload.dwData != COPYDATA_MAGIC || payload.lpData.is_null() || payload.cbData == 0 {
        return None;
    }
    let units = payload.cbData as usize / std::mem::size_of::<u16>();
    let slice = unsafe { std::slice::from_raw_parts(payload.lpData as *const u16, units) };
    let text = String::from_utf16_lossy(slice);
    Some(
        text.split('\0')
            .filter(|part| !part.is_empty())
            .map(str::to_owned)
            .collect(),
    )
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
    if message == activation_message() {
        push_message(AppMessage::ShowMain);
        return 0;
    }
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
    if message == WM_COPYDATA
        && let Some(args) = decode_command_line(lparam)
    {
        push_message(AppMessage::CommandLine(args));
        return 1;
    }
    let previous = PREVIOUS_WNDPROC.load(Ordering::Acquire);
    if previous != 0 {
        let proc: WNDPROC = unsafe { std::mem::transmute(previous) };
        unsafe { CallWindowProcW(proc, hwnd, message, wparam, lparam) }
    } else {
        unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
    }
}
