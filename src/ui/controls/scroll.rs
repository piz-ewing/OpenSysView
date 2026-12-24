//! [OpenSysView cpui extension] 滚动位置跨卸载保留。
//!
//! cpui 的滚动状态挂在控件 ID 上，控件不再声明（切换主页面、标签页或条件分支）
//! 后会被清理。这里用稳定的 host 键记录最后一次偏移，并在控件重新挂载的
//! 第一帧通过 `set_scroll_offset` / `set_scroll_offset_x` 恢复，使“进入标签刷新”
//! 与普通原地刷新一样保持滚动位置。

use cpui::{Response, Ui};

use crate::app::App;

impl App {
    pub(crate) fn sync_scroll_position(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        response: &Response,
    ) {
        self.sync_scroll_position_if(ui, host, response, true);
    }

    /// `restore == false` 用于本帧由调用方主动定位（例如定位进程后跳到指定行），
    /// 仍会标记挂载状态，避免下一帧把旧的保存位置重新恢复回来。
    pub(crate) fn sync_scroll_position_if(
        &mut self,
        ui: &mut Ui<'_>,
        host: &str,
        response: &Response,
        restore: bool,
    ) {
        // 与 cpui 内部局部状态同生命周期：控件在每个渲染 pass 被声明时保持，
        // 不再声明时由 cpui 在一个 pass 结束后清理。
        let newly_mounted = ui.local_mut(
            ("scroll_position_mounted", host.to_owned()),
            || true,
            |fresh| std::mem::replace(fresh, false),
        );
        if newly_mounted {
            if restore && let Some(&(x, y)) = self.table_scroll.get(host) {
                if x > 0.0 {
                    ui.set_scroll_offset_x(response, x);
                }
                if y > 0.0 {
                    ui.set_scroll_offset(response, y);
                }
            }
            return;
        }
        if ui.scroll_metrics(response).is_some() {
            self.table_scroll.insert(
                host.to_owned(),
                (ui.scroll_offset_x(response), ui.scroll_offset(response)),
            );
        }
    }
}
