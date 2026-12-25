//! 中国红主题装饰：四周描金外框、灯笼梅枝、内容区龙纹水印、回纹角花。
//!
//! 都是静态的轻量装饰，不接收输入、不参与布局、不请求持续重绘。

use cpui::{Bitmap, Color, Style, Ui};

use crate::ui::icons::Icons;

use super::tokens::ThemeSpec;

/// 右上角灯笼的显示高度（逻辑像素）；顶部裁去一截后等比缩小，底边停在表头上方。
const CHROME_LANTERN_HEIGHT: f32 = 97.0;

/// 主窗口外框：四条细金边 + 四个小圆角，避免全窗浮层拖慢重绘。
pub(super) fn main_overlay(ui: &mut Ui<'_>, _spec: &ThemeSpec, _icons: &mut Icons) {
    let (_, height) = ui.window_size();
    let border = if ui.theme().is_dark() {
        Color::hex(0xc99b4a)
    } else {
        Color::hex(0xf0d39a)
    };
    let radius = 8.0;
    ui.container(
        Style::row()
            .absolute()
            .left(radius)
            .right(radius)
            .top(0.0)
            .h(2.0)
            .bg(border),
    )
    .children(|_| {});
    ui.container(
        Style::row()
            .absolute()
            .left(radius)
            .right(radius)
            .bottom(0.0)
            .h(2.0)
            .bg(border),
    )
    .children(|_| {});
    ui.container(
        Style::row()
            .absolute()
            .left(0.0)
            .top(radius)
            .w(2.0)
            .h((height - radius * 2.0).max(0.0))
            .bg(border),
    )
    .children(|_| {});
    ui.container(
        Style::row()
            .absolute()
            .right(0.0)
            .top(radius)
            .w(2.0)
            .h((height - radius * 2.0).max(0.0))
            .bg(border),
    )
    .children(|_| {});
    for (key, path, left, top) in [
        (
            "cr_frame_tl",
            "icons/theme/china_red/frame_corner_tl.png",
            true,
            true,
        ),
        (
            "cr_frame_tr",
            "icons/theme/china_red/frame_corner_tr.png",
            false,
            true,
        ),
        (
            "cr_frame_bl",
            "icons/theme/china_red/frame_corner_bl.png",
            true,
            false,
        ),
        (
            "cr_frame_br",
            "icons/theme/china_red/frame_corner_br.png",
            false,
            false,
        ),
    ] {
        let Some(bitmap) = cached_art(ui, key, path) else {
            continue;
        };
        let mut style = Style::row().absolute().w(radius).h(radius);
        style = if left {
            style.left(0.0)
        } else {
            style.right(0.0)
        };
        style = if top {
            style.top(0.0)
        } else {
            style.bottom(0.0)
        };
        ui.container(style).children(|ui| {
            ui.image(&bitmap).size(radius, radius);
        });
    }
}

/// Caches an embedded ornament bitmap inside the current UI context so every frame shares one key.
fn cached_art(ui: &mut Ui<'_>, key: &'static str, path: &'static str) -> Option<Bitmap> {
    ui.local_mut(
        (key,),
        || crate::ui::icons::theme_art(path),
        |bitmap| bitmap.clone(),
    )
}

/// 主标签栏右上角的灯笼梅枝，随标签栏一起绘制并向上伸出到菜单/工具栏。
pub(super) fn tabs_lantern(ui: &mut Ui<'_>) {
    let lantern = cached_art(ui, "cr_lantern_bitmap", "icons/theme/china_red/lantern.png");
    if let Some(lantern) = lantern {
        let height = CHROME_LANTERN_HEIGHT;
        let width = height * 432.0 / 161.0;
        ui.container(
            Style::row()
                .absolute()
                .right(0.0)
                .bottom(5.0)
                .w(width)
                .h(height),
        )
        .children(|ui| {
            ui.image(&lantern).size(width, height);
        });
    }
}

/// 选中行左右两端的金色角花，使用和按钮相同的两张侧边图。
pub(super) fn selected_row_ornament(
    ui: &mut Ui<'_>,
    icons: &mut Icons,
    left: f32,
    width: f32,
    height: f32,
) {
    let width = width.max(32.0);
    let height = height.max(8.0);
    let side_width = (height * 0.52).max(8.0);
    ui.container(
        Style::row()
            .absolute()
            .left(left)
            .top(0.0)
            .w(width)
            .h(height),
    )
    .children(|ui| {
        for (path, on_left) in [
            ("icons/theme/china_red/button_side_left.png", true),
            ("icons/theme/china_red/button_side_right.png", false),
        ] {
            let Some(bitmap) = icons.get(path) else {
                continue;
            };
            let style = if on_left {
                Style::row().absolute().left(0.0).top(0.0)
            } else {
                Style::row().absolute().right(0.0).top(0.0)
            };
            ui.container(style.w(side_width).h(height)).children(|ui| {
                ui.image(&bitmap).size(side_width, height);
            });
        }
    });
}

/// 页面内容区的静态背景装饰：右侧龙纹水印。
pub(super) fn page_background(ui: &mut Ui<'_>, icons: &mut Icons) {
    let height = ui.window_size().1.max(0.0);
    if height > 80.0
        && let Some(bitmap) = icons.get("icons/theme/china_red/watermark.png")
    {
        let dragon_height = (height * 0.50).clamp(280.0, 460.0);
        let dragon_width = dragon_height * 0.92;
        ui.container(
            Style::row()
                .absolute()
                .right(54.0)
                .bottom(28.0)
                .w(dragon_width)
                .h(dragon_height),
        )
        .children(|ui| {
            ui.image(&bitmap).size(dragon_width, dragon_height);
        });
    }
}

/// 中国红主题边框按钮左右两侧的回纹角花（每侧一张图，上下角都在图内）。
pub(super) fn button_side_filigree(ui: &mut Ui<'_>, height: f32) {
    let height = height.max(10.0);
    let side_height = (height - 2.0).max(8.0);
    let side_width = (side_height * 0.38).max(6.0);
    for (path, on_left) in [
        ("icons/theme/china_red/button_side_left.png", true),
        ("icons/theme/china_red/button_side_right.png", false),
    ] {
        let key = if on_left {
            "cr_button_side_left"
        } else {
            "cr_button_side_right"
        };
        let Some(bitmap) = cached_art(ui, key, path) else {
            continue;
        };
        let style = if on_left {
            Style::row().absolute().left(1.0).top(1.0)
        } else {
            Style::row().absolute().right(1.0).top(1.0)
        };
        ui.container(style.w(side_width).h(side_height))
            .children(|ui| {
                ui.image(&bitmap).size(side_width, side_height);
            });
    }
}

/// 活动标签顶部的鎏金回纹角花。
pub(super) fn tab_gilt_cloud(ui: &mut Ui<'_>) {
    tab_gilt(ui, 8.0);
}

/// 普通标签顶部的淡金回纹角花。
pub(super) fn tab_gilt_idle(ui: &mut Ui<'_>) {
    tab_gilt(ui, 7.0);
}

fn tab_gilt(ui: &mut Ui<'_>, size: f32) {
    for (path, on_left) in [
        ("icons/theme/china_red/corner_ui_tl.png", true),
        ("icons/theme/china_red/corner_ui_tr.png", false),
    ] {
        let key = if on_left {
            "cr_tab_corner_left"
        } else {
            "cr_tab_corner_right"
        };
        let Some(bitmap) = cached_art(ui, key, path) else {
            continue;
        };
        let style = if on_left {
            Style::row().absolute().left(1.0).top(1.0)
        } else {
            Style::row().absolute().right(1.0).top(1.0)
        };
        ui.container(style.w(size).h(size)).children(|ui| {
            ui.image(&bitmap).size(size, size);
        });
    }
}
