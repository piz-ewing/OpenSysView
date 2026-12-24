//! shell32 未文档化导出的隔离层。
//!
//! `RunFileDlg` 未在 Windows SDK 中导出，只能按 ordinal 61 获取；该 ABI 并非稳定公开契约，
//! 这里将其限制在本模块内，取不到导出时退回有文档的 Win+R 输入路径。
use std::io;
use std::mem::transmute;
use std::ptr;

use windows_sys::Win32::{
    Foundation::{FreeLibrary, HWND},
    System::LibraryLoader::{GetProcAddress, LoadLibraryW},
};

type RunFileDlg = unsafe extern "system" fn(
    HWND,
    *mut core::ffi::c_void,
    *const u16,
    *const u16,
    *const u16,
    u32,
);

const RUN_FILE_DLG_ORDINAL: usize = 61;

#[cfg(test)]
pub(crate) fn ordinal_available() -> bool {
    unsafe {
        let module = LoadLibraryW(crate::windows::wide("shell32.dll").as_ptr());
        if module.is_null() {
            return false;
        }
        let address = GetProcAddress(module, RUN_FILE_DLG_ORDINAL as *const u8);
        FreeLibrary(module as _);
        address.is_some()
    }
}

/// Best-effort 打开系统“运行”对话框；未文档化入口不可用时退回键盘注入 fallback。
pub(crate) fn run_dialog() -> io::Result<()> {
    unsafe {
        let module = LoadLibraryW(crate::windows::wide("shell32.dll").as_ptr());
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        let _free_module = std::mem::DropGuard::new(module, |module| {
            FreeLibrary(module as _);
        });
        let Some(address) = GetProcAddress(module, RUN_FILE_DLG_ORDINAL as *const u8) else {
            log::debug!("shell32 RunFileDlg ordinal 61 不可用，退回 Win+R 输入");
            return run_dialog_shortcut_fallback();
        };
        let function: RunFileDlg = transmute(address);
        function(
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            0,
        );
    }
    Ok(())
}

fn run_dialog_shortcut_fallback() -> io::Result<()> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, SendInput, VK_LWIN, VK_R,
    };
    fn key_event(vk: u16, key_up: bool) -> INPUT {
        INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: windows_sys::Win32::UI::Input::KeyboardAndMouse::INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: 0,
                    dwFlags: if key_up { KEYEVENTF_KEYUP } else { 0 },
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        }
    }
    let inputs = [
        key_event(VK_LWIN, false),
        key_event(VK_R, false),
        key_event(VK_R, true),
        key_event(VK_LWIN, true),
    ];
    let sent = unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    };
    if sent == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::ordinal_available;

    #[test]
    fn run_dialog_ordinal_capability_is_reported() {
        // 能力检测：某些系统或兼容环境可能不提供未文档化导出，不硬断言必须存在。
        let available = ordinal_available();
        if !available {
            log::debug!("shell32 RunFileDlg ordinal 61 在此系统不可用，将使用 fallback");
        }
    }
}
