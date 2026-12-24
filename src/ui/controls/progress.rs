//! 统一进度条绘制：轨道与填充都使用足够对比度的主题色。

use cpui::{Rect, Sizing, Ui};

/// 绘制圆角进度条。`fraction` 会被限制在 0..=1。
pub fn progress_bar(ui: &mut Ui<'_>, fraction: f32, width: impl Into<Sizing>, height: f32) {
    let fraction = if fraction.is_nan() {
        0.0
    } else {
        fraction.clamp(0.0, 1.0)
    };
    let theme = ui.theme();
    let track = theme.border_strong.mix(theme.surface, 0.15);
    let filled_color = theme.accent;
    ui.canvas(width, height).paint(move |p| {
        let (w, h) = p.size();
        p.rounded(Rect::new(0.0, 0.0, w, h), h / 2.0, track);
        if fraction > 0.0 {
            let fill = (w * fraction).max(h).min(w);
            p.rounded(Rect::new(0.0, 0.0, fill, h), h / 2.0, filled_color);
        }
    });
}

/// 进度条右侧的百分比标签，使用主题统一的宽度、字号和颜色，避免 `100%` 折行。
pub fn progress_percent(ui: &mut Ui<'_>, fraction: f32) {
    let fraction = if fraction.is_nan() {
        0.0
    } else {
        fraction.clamp(0.0, 1.0)
    };
    let spec = crate::ui::theme::spec().footer;
    ui.text(format!("{}%", (fraction * 100.0).round() as i32))
        .text_size(spec.percent_size)
        .text_color(spec.percent_color)
        .w(spec.percent_width);
}
