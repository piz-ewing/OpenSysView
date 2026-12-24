//! 应用内主题化消息/确认对话框，替代系统 MessageBox。

use cpui::t;
use cpui::{Bitmap, Ui};

pub const APP_DIALOG_KEY: &str = "opensysview-app-dialog";

/// 在当前窗口内显示主题化消息框或确认框，允许自定义确认/取消按钮文字。
///
/// 返回 `Some(true)` 表示用户确认/点击确定，`Some(false)` 表示取消或关闭，
/// `None` 表示对话框仍然打开。调用方负责在请求时打开同一个 key。
pub fn message_dialog_with_labels(
    ui: &mut Ui<'_>,
    key: &str,
    title: &str,
    body: &str,
    icon: Option<&Bitmap>,
    confirm: bool,
    confirm_label: Option<&str>,
    cancel_label: Option<&str>,
) -> Option<bool> {
    let ok_label = confirm_label.map(str::to_owned).unwrap_or_else(|| {
        if confirm {
            t!("yes").to_string()
        } else {
            t!("ok").to_string()
        }
    });
    let cancel_label = confirm.then(|| {
        cancel_label
            .map(str::to_owned)
            .unwrap_or_else(|| t!("no").to_string())
    });
    let mut result = None;
    ui.dialog(key).title(title).children(|ui| {
        ui.column().w_fill().gap(16.0).children(|ui| {
            ui.row().w_fill().gap(12.0).items_start().children(|ui| {
                if let Some(icon) = icon {
                    ui.image(icon).size(32.0, 32.0);
                }
                ui.text(body).w_fill();
            });
            ui.row().w_fill().justify_end().gap(8.0).children(|ui| {
                if let Some(cancel_label) = cancel_label.as_ref()
                    && ui.button(cancel_label.clone()).outline().clicked()
                {
                    result = Some(false);
                }
                if ui.button(ok_label.clone()).primary().clicked() {
                    result = Some(true);
                }
            });
        });
    });
    if ui.dialog_dismissed(key) {
        return Some(false);
    }
    if result.is_some() {
        ui.close_dialog(key);
    }
    result
}
