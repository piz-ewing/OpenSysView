//! 元旦主题装饰：顶部山形底图、右上角梅花枝与如意结、内容区水墨日出插画与底部祥云。
//!
//! 都是静态的轻量装饰，不接收输入、不参与布局、不请求持续重绘。

use cpui::{Style, Ui};

use crate::ui::icons::Icons;

use super::tokens::ThemeSpec;

/// 梅花枝长素材的宽高比（3076 × 895），固定按逻辑像素显示（类似中国红灯笼的固定尺寸，不随窗口宽度拉伸）。
const BLOSSOM_ASPECT: f32 = 3076.0 / 895.0;

/// 内容区水墨插画的宽高比（900 × 518）。
const ILLUSTRATION_ASPECT: f32 = 900.0 / 518.0;

/// 祥云底图的宽高比（420 × 130）。
const CLOUD_ASPECT: f32 = 420.0 / 130.0;

/// 山形底图内山体右缘距离素材右边缘的留白比例。
const MOUNTAIN_CONTENT_RIGHT: f32 = 0.0376;

/// 主窗口底层背景：标题栏、菜单栏与工具栏后方的水彩山形，底边止于主标签栏上沿。
pub(super) fn window_backdrop(ui: &mut Ui<'_>, spec: &ThemeSpec, icons: &mut Icons) {
    let (window_width, _) = ui.window_size();
    if window_width < 80.0 {
        return;
    }
    let Some(bitmap) = icons.get("icons/theme/new_year/top_mountains.png") else {
        return;
    };
    let (bitmap_width, bitmap_height) = bitmap.size();
    if bitmap_width == 0 || bitmap_height == 0 {
        return;
    }
    let header_height = spec.titlebar.height + ui.theme().control_height_sm + spec.toolbar.height;
    let aspect = bitmap_width as f32 / bitmap_height as f32;
    let width = (window_width * 0.285).clamp(280.0, 480.0);
    let height = width / aspect;
    // 山体右缘对齐图稿中约 90% 宽度处，左侧与窗口标题留出空白。
    let right = (window_width * 0.097 - width * MOUNTAIN_CONTENT_RIGHT).max(0.0);
    // 底部多余的雾气由不透明的主标签栏自然遮住；山尖至少保留在窗口内。
    let top = (header_height - height - 4.0).max(-2.0);
    let style = Style::row()
        .absolute()
        .right(right)
        .top(top)
        .w(width)
        .h(height);
    let style = if ui.theme().is_dark() {
        style.opacity(0.42)
    } else {
        style
    };
    ui.container(style).children(|ui| {
        ui.image(&bitmap).size(width, height);
    });
}

/// 主窗口前景装饰：右上角梅花枝，固定尺寸贴在菜单栏、工具栏与主标签栏右侧的空白区域，
/// 不进入下方列表，也不遮挡标题栏窗口按钮。
pub(super) fn main_overlay(ui: &mut Ui<'_>, spec: &ThemeSpec, icons: &mut Icons) {
    let (window_width, _) = ui.window_size();
    // 窗口过窄时标签栏已占满右侧，跳过装饰以免盖住标签。
    if window_width < 780.0 {
        return;
    }
    let Some(bitmap) = icons.get("icons/theme/new_year/blossom.png") else {
        return;
    };
    let top = spec.titlebar.height;
    let band_height = ui.theme().control_height_sm + spec.toolbar.height + spec.tabs.bar_height;
    let height = band_height;
    let width = height * BLOSSOM_ASPECT;
    ui.container(
        Style::row()
            .absolute()
            .right(0.0)
            .top(top)
            .w(width)
            .h(height),
    )
    .children(|ui| {
        ui.image(&bitmap).size(width, height);
    });
}

/// 页面内容区的静态背景装饰：右下角水墨日出插画，左下角祥云。
pub(super) fn page_background(ui: &mut Ui<'_>, icons: &mut Icons) {
    let height = ui.window_size().1.max(0.0);
    if height <= 80.0 {
        return;
    }
    let dark = ui.theme().is_dark();
    if let Some(bitmap) = icons.get("icons/theme/new_year/illustration.png") {
        let picture_height = (height * 0.52).clamp(260.0, 620.0);
        let picture_width = picture_height * ILLUSTRATION_ASPECT;
        // 底边对齐页面底部（过滤栏之后），下半截由不透明的过滤栏自然遮住，
        // 让「2027 元旦」题字正好停在过滤栏上方。
        let style = Style::row()
            .absolute()
            .right(8.0)
            .bottom(0.0)
            .w(picture_width)
            .h(picture_height);
        let style = if dark { style.opacity(0.28) } else { style };
        ui.container(style).children(|ui| {
            ui.image(&bitmap).size(picture_width, picture_height);
        });
    }
    if let Some(bitmap) = icons.get("icons/theme/new_year/cloud_left.png") {
        let cloud_height = (height * 0.05).clamp(32.0, 48.0);
        let cloud_width = cloud_height * CLOUD_ASPECT;
        let style = Style::row()
            .absolute()
            .left(0.0)
            .bottom(38.0)
            .w(cloud_width)
            .h(cloud_height);
        let style = if dark {
            style.opacity(0.42)
        } else {
            style.opacity(0.9)
        };
        ui.container(style).children(|ui| {
            ui.image(&bitmap).size(cloud_width, cloud_height);
        });
    }
}
