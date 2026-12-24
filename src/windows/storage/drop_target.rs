//! Windows 拖放目标相关的 UIPI 适配。
//!
//! 非管理员模式下 cpui 通过 OLE `IDropTarget` 接收拖放；管理员模式下 Explorer
//! 处于较低完整性级别，OLE 拖放会被 UIPI 拦截。这里仅在管理员模式下切换到
//! 传统 `WM_DROPFILES` 路径：允许跨完整性级别消息、撤销 OLE drop target、
//! 子类化主窗口 WndProc，并把拖入的文件路径排队交给 UI 线程处理。

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};

use crate::services::background::Wake;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::Ole::RevokeDragDrop;
use windows_sys::Win32::UI::Shell::{
    DragAcceptFiles, DragFinish, DragQueryFileW, DragQueryPoint, HDROP,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, ChangeWindowMessageFilterEx, DefWindowProcW, GWLP_WNDPROC, MSGFLT_ALLOW,
    SetWindowLongPtrW, WM_COPYDATA, WM_DROPFILES, WNDPROC,
};

/// Explorer 跨完整性级别拖放文件时使用的未公开消息。
const WM_COPYGLOBALDATA: u32 = 0x0049;

pub struct ElevatedDrop {
    pub paths: Vec<PathBuf>,
    pub point: Option<(i32, i32)>,
}

thread_local! {
    static PENDING: RefCell<VecDeque<ElevatedDrop>> = RefCell::new(VecDeque::new());
    static WAKE: RefCell<Option<Wake>> = RefCell::new(None);
    static INSTALLED_HWND: Cell<isize> = const { Cell::new(0) };
}

static PREVIOUS_WNDPROC: AtomicIsize = AtomicIsize::new(0);

/// 安装管理员模式下的传统文件拖放支持；同一个主窗口只安装一次。
pub fn install_elevated(hwnd: isize, wake: Option<Wake>) {
    if hwnd == 0 {
        return;
    }
    let installed = INSTALLED_HWND.with(|installed| {
        if installed.get() == hwnd {
            return true;
        }
        installed.set(hwnd);
        false
    });
    if installed {
        return;
    }
    WAKE.with(|slot| *slot.borrow_mut() = wake);
    PENDING.with(|queue| queue.borrow_mut().clear());

    let handle = hwnd as HWND;
    unsafe {
        // 先移除 cpui 注册的 OLE drop target；UIPI 下 OLE 回调不会到达。
        let _ = RevokeDragDrop(handle);
        for message in [WM_DROPFILES, WM_COPYDATA, WM_COPYGLOBALDATA] {
            let _ = ChangeWindowMessageFilterEx(handle, message, MSGFLT_ALLOW, ptr::null_mut());
        }
        DragAcceptFiles(handle, 1);
        let previous = SetWindowLongPtrW(
            handle,
            GWLP_WNDPROC,
            drop_wndproc as *const () as usize as isize,
        );
        if previous == 0 {
            log::warn!("Failed to subclass main window for WM_DROPFILES");
            INSTALLED_HWND.with(|installed| installed.set(0));
            return;
        }
        PREVIOUS_WNDPROC.store(previous, Ordering::Release);
    }
    log::info!("Enabled elevated file drop via WM_DROPFILES");
}

/// 取出本帧由传统 `WM_DROPFILES` 路径拖入的文件与客户端坐标。
pub fn take_dropped_files() -> Vec<ElevatedDrop> {
    PENDING.with(|queue| queue.borrow_mut().drain(..).collect())
}

unsafe extern "system" fn drop_wndproc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_DROPFILES {
        let drop = wparam as HDROP;
        let mut paths = Vec::new();
        let count = unsafe { DragQueryFileW(drop, u32::MAX, ptr::null_mut(), 0) };
        for index in 0..count {
            let len = unsafe { DragQueryFileW(drop, index, ptr::null_mut(), 0) } as usize;
            if len == 0 {
                continue;
            }
            let mut buffer = vec![0u16; len + 1];
            let copied =
                unsafe { DragQueryFileW(drop, index, buffer.as_mut_ptr(), buffer.len() as u32) }
                    as usize;
            if copied > 0 {
                buffer.truncate(copied);
                paths.push(PathBuf::from(String::from_utf16_lossy(&buffer)));
            }
        }
        let mut point = POINT { x: 0, y: 0 };
        let has_point = unsafe { DragQueryPoint(drop, &mut point) } != 0;
        unsafe { DragFinish(drop) };
        if !paths.is_empty() {
            let entry = ElevatedDrop {
                paths,
                point: has_point.then_some((point.x, point.y)),
            };
            PENDING.with(|queue| queue.borrow_mut().push_back(entry));
            WAKE.with(|slot| {
                if let Some(wake) = slot.borrow().as_ref() {
                    wake();
                }
            });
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
