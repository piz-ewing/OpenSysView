//! 按窗口分发的 toast 队列与窗口归属解析。
//!
//! 渲染期间 `current_toast_window` 指向正在绘制的窗口，所有 `notify_toast` 直接入该窗口队列；
//! 后台结果在 `update()` 中按来源窗口（任务键窗口 ID 或提交时记录的 `Invocation`）入队，
//! 来源窗口已关闭时回退到主窗口，避免提示丢失或写给已关闭的窗口。

use super::*;

use crate::application::operation::Invocation;

/// 单个窗口在两次渲染之间最多积压的 toast 数量，超出时丢弃最旧的。
const MAX_PENDING_TOASTS_PER_WINDOW: usize = 16;

impl App {
    pub(crate) fn child_window(window_id: u64) -> Window {
        Window::named(("win", window_id))
    }

    /// 从操作来源中取出目标窗口；被动刷新/后台任务默认属于主窗口。
    pub(crate) fn invocation_window(invocation: &Invocation) -> Window {
        match invocation {
            Invocation::User { window } => *window,
            Invocation::Passive(_) => Window::MAIN,
        }
    }

    pub(crate) fn current_invocation_window(&self) -> Window {
        Self::invocation_window(&self.current_invocation())
    }

    /// 窗口是否还能接收提示。正在渲染的子窗口会临时从 `windows` 表移出，
    /// 因此 `current_filter_window` 也要算作存活。
    pub(crate) fn is_toast_window_alive(&self, window: Window) -> bool {
        window == Window::MAIN
            || window == self.current_filter_window
            || self
                .windows
                .values()
                .any(|state| Self::child_window(state.id) == window)
    }

    pub(crate) fn live_toast_window(&self, window: Window) -> Window {
        if self.is_toast_window_alive(window) {
            window
        } else {
            Window::MAIN
        }
    }

    /// 入队一条 toast 到当前窗口上下文；`None` 表示没有消息。
    pub(crate) fn notify_toast(&mut self, message: Option<ToastMessage>) {
        if let Some(message) = message {
            self.queue_toast(self.current_toast_window, message);
        }
    }

    /// 入队一条 toast 到指定窗口，不做存活检查（调用方已确认目标窗口）。
    pub(crate) fn queue_toast(&mut self, window: Window, message: ToastMessage) {
        let queue = self.pending_toasts.entry(window).or_default();
        if queue.len() >= MAX_PENDING_TOASTS_PER_WINDOW {
            queue.pop_front();
        }
        queue.push_back(message);
    }

    /// 把异步结果产生的提示投给来源窗口；来源窗口已关闭时回退到主窗口。
    pub(crate) fn queue_toast_for_window(&mut self, window: Window, message: ToastMessage) {
        let target = self.live_toast_window(window);
        self.queue_toast(target, message);
    }

    /// 为当前窗口设置 toast 位置与标题栏安全边距；所有窗口共用同一套布局。
    pub(crate) fn configure_toast_layout(ui: &mut Ui<'_>) {
        let titlebar_height = crate::ui::theme::spec().titlebar.height;
        ui.set_toast_position(ToastPosition::TopRight);
        ui.set_toast_insets(Edges {
            top: titlebar_height,
            ..Edges::default()
        });
    }

    /// 取出并渲染指定窗口的待显示 toast；只应在该窗口自己的 `Ui` 上调用。
    pub(crate) fn drain_window_toasts(&mut self, ui: &mut Ui<'_>, window: Window) {
        let Some(queue) = self.pending_toasts.remove(&window) else {
            return;
        };
        for msg in queue {
            let (title, description) = super::toast_display(&msg.text);
            match msg.level {
                ToastLevel::Info => {
                    let toast = ui.toast(title).primary();
                    if let Some(description) = description {
                        toast.description(description);
                    }
                }
                ToastLevel::Warn | ToastLevel::Error => {
                    let toast = if msg.level == ToastLevel::Error {
                        ui.toast(title).danger()
                    } else {
                        ui.toast(title).warning()
                    };
                    if let Some(description) = description {
                        toast.description(description);
                    }
                }
            }
        }
    }

    /// 窗口关闭时丢弃该窗口尚未显示完的 toast。
    pub(crate) fn remove_window_toasts(&mut self, window: Window) {
        self.pending_toasts.remove(&window);
    }

    /// 清理已经不在 `windows` 表中的窗口队列，避免异常关闭路径残留待发消息。
    pub(crate) fn prune_orphan_toasts(&mut self) {
        let open: Vec<Window> = self
            .windows
            .values()
            .map(|state| Self::child_window(state.id))
            .collect();
        self.pending_toasts
            .retain(|window, _| *window == Window::MAIN || open.contains(window));
    }

    /// 为数据任务结果选择目标窗口：优先任务键携带的窗口 ID，其次提交时记录的 `Invocation`；
    /// 来源窗口已经关闭时回退主窗口。
    pub(crate) fn data_job_toast_window(
        &self,
        key: &crate::services::background::DataJobKey,
        invocation: &Invocation,
    ) -> Window {
        use crate::services::background::DataJobKey;
        let from_key = match key {
            DataJobKey::DriverDevices(id)
            | DataJobKey::DriverIoDispatch(id)
            | DataJobKey::MinifilterOps(id)
            | DataJobKey::DriverDispatch(id, _)
            | DataJobKey::DriverDispatchSymbols(id)
            | DataJobKey::DriverDispatchWeakSymbols(id)
            | DataJobKey::NdisProperties(id)
            | DataJobKey::EtwStackSymbols(id, _) => Some(Self::child_window(*id)),
            _ => None,
        };
        let target = from_key
            .or_else(|| match invocation {
                Invocation::User { window } => Some(*window),
                Invocation::Passive(_) => None,
            })
            .unwrap_or(Window::MAIN);
        self.live_toast_window(target)
    }

    #[cfg(test)]
    pub(crate) fn pending_toast_texts(&self, window: Window) -> Vec<String> {
        self.pending_toasts
            .get(&window)
            .map(|queue| queue.iter().map(|msg| msg.text.clone()).collect())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::application::error::AppError;

    #[test]
    fn ui_toast_uses_rendering_window_instead_of_main() {
        let mut app = App::default();
        let child = Window::named(("win", 7));
        app.current_filter_window = child;
        app.current_toast_window = child;
        app.notify_toast(Some(ToastMessage::info("child failed")));

        assert!(app.pending_toast_texts(Window::MAIN).is_empty());
        assert_eq!(app.pending_toast_texts(child), vec!["child failed"]);
    }

    #[test]
    fn async_toast_falls_back_to_main_after_origin_window_closes() {
        let mut app = App::default();
        let closed = Window::named(("win", 8));
        app.current_filter_window = Window::MAIN;
        app.current_toast_window = Window::MAIN;
        app.queue_toast_for_window(closed, ToastMessage::error("late failure"));

        assert!(app.pending_toast_texts(closed).is_empty());
        assert_eq!(app.pending_toast_texts(Window::MAIN), vec!["late failure"]);
    }

    #[test]
    fn error_toast_follows_invocation_window_while_it_is_rendering() {
        let mut app = App::default();
        let child = Window::named(("win", 9));
        app.current_filter_window = child;
        app.current_toast_window = child;
        app.handle_app_error(
            AppError::Validation(crate::application::error::ValidationError::message("bad")),
            Invocation::User { window: child },
        );
        // 该错误不需要提权，直接作为 toast 发回正在渲染的子窗口。
        assert!(app.pending_toast_texts(Window::MAIN).is_empty());
        assert_eq!(app.pending_toast_texts(child).len(), 1);
    }

    #[test]
    fn closed_window_toasts_are_discarded_and_orphans_are_pruned() {
        let mut app = App::default();
        let child = Window::named(("win", 10));
        app.queue_toast(child, ToastMessage::info("stale"));
        app.remove_window_toasts(child);
        assert!(app.pending_toast_texts(child).is_empty());

        app.queue_toast(child, ToastMessage::info("orphan"));
        app.queue_toast(Window::MAIN, ToastMessage::info("keep"));
        app.prune_orphan_toasts();
        assert!(app.pending_toast_texts(child).is_empty());
        assert_eq!(app.pending_toast_texts(Window::MAIN), vec!["keep"]);
    }

    #[test]
    fn draining_one_window_keeps_other_windows_toasts_pending() {
        let mut app = App::default();
        let child = Window::named(("win", 11));
        app.queue_toast(child, ToastMessage::info("child"));
        app.queue_toast(Window::MAIN, ToastMessage::info("main"));

        struct Harness {
            app: App,
        }
        impl cpui::App for Harness {
            fn ui(&mut self, ui: &mut cpui::Ui<'_>) {
                App::configure_toast_layout(ui);
                self.app.drain_window_toasts(ui, Window::MAIN);
            }
        }
        let Ok(mut target) = cpui::Offscreen::new(400.0, 300.0, 1.0) else {
            return;
        };
        let mut ctx = cpui::Context::new(cpui::Theme::light());
        let mut harness = Harness { app };
        ctx.frame(&mut target, &mut harness);

        assert!(harness.app.pending_toast_texts(Window::MAIN).is_empty());
        assert_eq!(harness.app.pending_toast_texts(child), vec!["child"]);
    }

    #[test]
    fn data_job_toast_window_prefers_job_key_window_and_checks_alive() {
        use crate::application::operation::{Invocation, PassiveOrigin};
        use crate::services::background::DataJobKey;

        let mut app = App::default();
        let passive = Invocation::Passive(PassiveOrigin::DataJob { key: "k".into() });
        // 子窗口不存在时回退主窗口。
        assert_eq!(
            app.data_job_toast_window(&DataJobKey::DriverDevices(5), &passive),
            Window::MAIN
        );
        // 子窗口正在渲染时（current_filter_window 指向它）归属该窗口。
        let child = App::child_window(5);
        app.current_filter_window = child;
        assert_eq!(
            app.data_job_toast_window(&DataJobKey::DriverDevices(5), &passive),
            child
        );
        // 普通数据任务按提交时的 Invocation 归属。
        let user = Invocation::User { window: Window::MAIN };
        assert_eq!(
            app.data_job_toast_window(
                &DataJobKey::KernelTableSymbols(
                    crate::services::background::KernelSymbolTable::NotifyCallbacks,
                ),
                &user,
            ),
            Window::MAIN
        );
    }
}
