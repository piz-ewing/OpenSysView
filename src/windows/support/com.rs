//! 线程级 COM apartment 初始化统一入口。

/// 在当前线程以 STA 模式初始化 COM；已初始化（包括其他 apartment 模式）时保持现状。
pub(crate) fn ensure_sta() {
    use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
    thread_local! {
        static INIT: () = {
            let _ = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        };
    }
    INIT.with(|_| {});
}
