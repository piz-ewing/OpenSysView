//! 圣诞主题装饰：顶部糖果线与积雪、彩灯带、右上松枝挂件、飘雪与活动标签积雪帽。
//!
//! 全部以 `canvas` 的绝对定位覆盖层绘制，`pointer_events_none` 不接收输入，也不参与布局。

use cpui::{
    Color, ColorStop, FillRule, GradientShape, LineJoin, Painter, Path, Rect, Sizing, StrokeStyle,
    Style, Ui,
};

use super::tokens::ThemeSpec;
use crate::ui::icons::Icons;

fn circle_fill(p: &mut Painter<'_>, cx: f32, cy: f32, r: f32, color: Color) {
    p.rounded(Rect::new(cx - r, cy - r, r * 2.0, r * 2.0), r, color);
}

/// 主窗口装饰覆盖层，在根布局最后声明，画在所有页面与状态栏之上。
pub(super) fn main_overlay(ui: &mut Ui<'_>, spec: &ThemeSpec, _icons: &mut Icons) {
    let (width, height) = ui.window_size();
    let width = width.max(1.0);
    let height = height.max(1.0);
    ui.container(Style::row().absolute().left(0.0).right(0.0).top(0.0).h(9.0))
        .children(|ui| {
            ui.canvas(Sizing::FILL, 9.0)
                .pointer_events_none()
                .paint(|p| paint_top_trim(p, width));
        });

    // 菜单栏下沿的彩灯串：静态灯线 + 每颗灯泡独立小画布，只重绘光晕变化的局部区域。
    let now = std::time::Instant::now();
    let elapsed = ui.local_mut(
        ("christmas_snow_epoch",),
        || now,
        |epoch| now.saturating_duration_since(*epoch).as_secs_f32(),
    );
    let dark = ui.theme().is_dark();
    let garland_top = spec.titlebar.height + 25.0;
    ui.container(
        Style::row()
            .absolute()
            .left(0.0)
            .right(0.0)
            .top(garland_top)
            .h(16.0),
    )
    .children(|ui| {
        ui.canvas(Sizing::FILL, 16.0)
            .pointer_events_none()
            .paint(|p| paint_fairy_static(p, width, dark));
    });
    paint_fairy_bulbs(ui, width, garland_top, elapsed);

    // 右上松枝、蝴蝶结与三颗半透明圣诞球，静态覆盖在菜单/工具栏右侧空白处。
    let top = spec.titlebar.height + 26.0;
    ui.container(Style::row().absolute().right(8.0).top(top).w(108.0).h(72.0))
        .children(|ui| {
            ui.canvas(108.0, 72.0)
                .pointer_events_none()
                .paint(paint_corner_ornaments);
        });

    // 轻量动态飘雪覆盖层：圆点雪、六角雪花与柔光雪团，每片雪独立小画布，失焦时也继续播放。
    for particle in snow_particles(width, height, elapsed, dark) {
        let half = particle.size * 0.5;
        ui.container(
            Style::row()
                .absolute()
                .left(particle.x - half)
                .top(particle.y - half)
                .w(particle.size)
                .h(particle.size),
        )
        .children(|ui| {
            ui.canvas(particle.size, particle.size)
                .pointer_events_none()
                .paint(move |p| paint_snow_particle(p, particle.size, particle.kind));
        });
    }
    ui.request_repaint_after(std::time::Duration::from_millis(50));
}

fn paint_fairy_static(p: &mut Painter<'_>, width: f32, dark: bool) {
    let wire = if dark {
        Color::hex(0x1e4d38).alpha(0.85)
    } else {
        Color::hex(0x245c43).alpha(0.62)
    };
    let needle = Color::hex(0x245c43).alpha(if dark { 0.55 } else { 0.42 });
    let swags = 8;
    let span = width / swags as f32;
    let sag = 7.2;
    let mut path = Path::new();
    path.move_to(0.0, 2.0);
    for i in 0..swags {
        let x0 = i as f32 * span;
        let x1 = (i + 1) as f32 * span;
        path.quad_to((x0 + x1) * 0.5, 2.0 + sag * 1.8, x1, 2.0);
    }
    p.stroke_path(&path, StrokeStyle::new(1.35).join(LineJoin::Round), wire);

    // 沿灯线缠几根小松针。
    for i in 0..swags {
        let x0 = i as f32 * span;
        let xm = x0 + span * 0.5;
        for (x, y) in [
            (x0 + span * 0.22, 2.0 + sag * 0.87),
            (xm, 2.0 + sag),
            (x0 + span * 0.78, 2.0 + sag * 0.87),
        ] {
            p.line((x, y), (x - 3.4, y - 2.4), 1.0, needle);
            p.line((x, y), (x + 3.4, y - 2.4), 1.0, needle);
            p.line((x, y), (x, y + 3.0), 0.9, needle);
        }
    }
}

fn garland_palette() -> [(Color, Color, Color); 4] {
    [
        (
            Color::hex(0xf3cf6e),
            Color::hex(0xfff3c4),
            Color::hex(0xe5b94c),
        ),
        (
            Color::hex(0xf26b70),
            Color::hex(0xffd0d2),
            Color::hex(0xd9383e),
        ),
        (
            Color::hex(0x48b886),
            Color::hex(0xc8f5df),
            Color::hex(0x24825a),
        ),
        (
            Color::hex(0x89c8f2),
            Color::hex(0xdbf2ff),
            Color::hex(0x56a3d9),
        ),
    ]
}

fn paint_fairy_bulbs(ui: &mut Ui<'_>, width: f32, top: f32, time: f32) {
    let swags = 8;
    let span = width / swags as f32;
    let sag = 7.2;
    let palette = garland_palette();
    for i in 0..swags {
        let x0 = i as f32 * span;
        let x1 = (i + 1) as f32 * span;
        let xm = (x0 + x1) * 0.5;
        for (idx, t) in [0.24f32, 0.5, 0.76].into_iter().enumerate() {
            let mt = 1.0 - t;
            let x = mt * mt * x0 + 2.0 * mt * t * xm + t * t * x1;
            let y = mt * mt * 2.0 + 2.0 * mt * t * (2.0 + sag * 1.8) + t * t * 2.0;
            let (halo, core, mid) = palette[(i * 3 + idx) % palette.len()];
            let phase = (i * 3 + idx) as f32 * 0.72;
            let pulse = 0.5 + 0.5 * (time * 2.4 + phase).sin();
            ui.container(
                Style::row()
                    .absolute()
                    .left(x - 7.0)
                    .top(top + y - 5.0)
                    .w(14.0)
                    .h(14.0),
            )
            .children(|ui| {
                ui.canvas(14.0, 14.0)
                    .pointer_events_none()
                    .paint(move |p| paint_fairy_bulb(p, halo, core, mid, pulse));
            });
        }
    }
}

fn paint_fairy_bulb(p: &mut Painter<'_>, halo: Color, core: Color, mid: Color, pulse: f32) {
    let (x, y) = (7.0, 5.0);
    let cx = x;
    let cy = y + 3.6;
    // 光晕随呼吸明显扩张、变亮；灯泡本体也由暗到亮变化，避免只在极小范围内改变透明度。
    let halo_radius = 4.3 + 1.3 * pulse;
    circle_fill(
        p,
        cx,
        cy - 0.2,
        halo_radius,
        halo.alpha(0.05 + 0.23 * pulse),
    );
    circle_fill(
        p,
        cx,
        cy - 0.2,
        2.8 + 0.7 * pulse,
        halo.alpha(0.08 + 0.27 * pulse),
    );
    // 灯座。
    p.rounded(
        Rect::new(x - 1.2, y - 0.4, 2.4, 2.6),
        0.7,
        Color::hex(0x2b4c3d).alpha(0.85),
    );
    // 灯泡玻璃与高光。
    circle_fill(p, cx, cy + 0.1, 2.25, mid.alpha(0.55 + 0.42 * pulse));
    circle_fill(p, cx - 0.7, cy - 0.9, 0.75, core.alpha(0.32 + 0.62 * pulse));
    // 呼吸到较亮阶段时补一层中心亮斑。
    let hot = ((pulse - 0.4) / 0.6).clamp(0.0, 1.0);
    if hot > 0.0 {
        circle_fill(p, cx, cy + 0.1, 1.25, core.alpha(0.28 * hot));
    }
}

fn snowfall_noise(seed: u32) -> f32 {
    let mut x = seed.wrapping_mul(0x9e37_79b1);
    x ^= x >> 15;
    x = x.wrapping_mul(0x85eb_ca6b);
    x ^= x >> 13;
    x = x.wrapping_mul(0xc2b2_ae35);
    x ^= x >> 16;
    (x & 0x00ff_ffff) as f32 / 16_777_215.0
}

#[derive(Clone, Copy)]
enum SnowKind {
    Dot {
        radius: f32,
        dot: Color,
        core: Color,
    },
    Crystal {
        size: f32,
        color: Color,
    },
    Glow {
        radius: f32,
        tint: Color,
    },
}

struct SnowParticle {
    x: f32,
    y: f32,
    size: f32,
    kind: SnowKind,
}

fn snow_particles(width: f32, height: f32, t: f32, dark: bool) -> Vec<SnowParticle> {
    const COUNT: u32 = 24;
    let span = height + 60.0;
    let mut particles = Vec::with_capacity(COUNT as usize);

    // 远景/中景雪点。
    let dot_color = if dark {
        Color::hex(0xe9f4fd).alpha(0.56)
    } else {
        Color::hex(0x7fb2d1).alpha(0.46)
    };
    let core_color = Color::hex(0xffffff).alpha(if dark { 0.7 } else { 0.62 });
    for i in 0..COUNT {
        if i % 6 == 1 || i % 8 == 6 {
            continue;
        }
        let n1 = snowfall_noise(i * 17 + 1);
        let n2 = snowfall_noise(i * 17 + 2);
        let n3 = snowfall_noise(i * 17 + 3);
        let n4 = snowfall_noise(i * 17 + 4);
        let speed = 10.0 + n1 * 15.0;
        let sway = 3.0 + n2 * 6.0;
        let x = (n3 * width + (t * (0.42 + n4 * 0.35) + n1 * 6.28).sin() * sway).rem_euclid(width);
        let y = (n4 * span + t * speed).rem_euclid(span) - 30.0;
        let radius = 0.8 + n2 * 1.7;
        particles.push(SnowParticle {
            x,
            y,
            size: 10.0,
            kind: SnowKind::Dot {
                radius,
                dot: dot_color,
                core: core_color,
            },
        });
    }

    // 少量清晰的六角雪花。
    let crystal_color = if dark {
        Color::hex(0xd6ebfa).alpha(0.50)
    } else {
        Color::hex(0x6da3c4).alpha(0.38)
    };
    for i in 0..COUNT {
        if i % 6 != 1 {
            continue;
        }
        let n1 = snowfall_noise(i * 23 + 5);
        let n2 = snowfall_noise(i * 23 + 6);
        let n3 = snowfall_noise(i * 23 + 7);
        let n4 = snowfall_noise(i * 23 + 8);
        let speed = 8.0 + n1 * 7.0;
        let sway = 6.0 + n2 * 7.0;
        let x = (n3 * width + (t * (0.35 + n4 * 0.25) + n1 * 6.28).sin() * sway).rem_euclid(width);
        let y = (n4 * span + t * speed).rem_euclid(span) - 30.0;
        particles.push(SnowParticle {
            x,
            y,
            size: 24.0,
            kind: SnowKind::Crystal {
                size: 4.2 + n2 * 3.4,
                color: crystal_color,
            },
        });
    }

    // 前景柔光雪团。
    for i in 0..COUNT {
        if i % 8 != 6 {
            continue;
        }
        let n1 = snowfall_noise(i * 31 + 11);
        let n2 = snowfall_noise(i * 31 + 12);
        let n3 = snowfall_noise(i * 31 + 13);
        let n4 = snowfall_noise(i * 31 + 14);
        let speed = 13.0 + n1 * 8.0;
        let sway = 8.0 + n2 * 7.0;
        let x = (n3 * width + (t * (0.38 + n4 * 0.28) + n1 * 6.28).sin() * sway).rem_euclid(width);
        let y = (n4 * span + t * speed).rem_euclid(span) - 30.0;
        let r = 5.5 + n2 * 5.5;
        let tint = if dark {
            Color::hex(0xe3f2ff).alpha(0.17)
        } else {
            Color::hex(0xcfe7f6).alpha(0.34)
        };
        particles.push(SnowParticle {
            x,
            y,
            size: 26.0,
            kind: SnowKind::Glow { radius: r, tint },
        });
    }
    particles
}

fn paint_snow_particle(p: &mut Painter<'_>, size: f32, kind: SnowKind) {
    let c = size * 0.5;
    match kind {
        SnowKind::Dot { radius, dot, core } => {
            circle_fill(p, c, c, radius, dot);
            if radius > 1.4 {
                circle_fill(p, c - radius * 0.25, c - radius * 0.25, radius * 0.4, core);
            }
        }
        SnowKind::Crystal {
            size: crystal,
            color,
        } => {
            paint_snow_crystal(p, c, c, crystal, color);
        }
        SnowKind::Glow { radius, tint } => {
            let stops = [
                ColorStop::new(tint, 0.0),
                ColorStop::new(tint.alpha(0.0), 1.0),
            ];
            p.fill_gradient(
                Rect::new(c - radius, c - radius, radius * 2.0, radius * 2.0),
                radius,
                GradientShape::Radial,
                &stops,
            );
        }
    }
}

fn paint_snow_crystal(p: &mut Painter<'_>, cx: f32, cy: f32, size: f32, color: Color) {
    use std::f32::consts::PI;
    for k in 0..3 {
        let angle = k as f32 * PI / 3.0 + 0.28;
        let (dx, dy) = (angle.cos() * size, angle.sin() * size);
        p.line((cx - dx, cy - dy), (cx + dx, cy + dy), 1.25, color);
        for sign in [-1.0f32, 1.0] {
            let (bx, by) = (cx + dx * sign * 0.62, cy + dy * sign * 0.62);
            let base = if sign > 0.0 { angle } else { angle + PI };
            for branch in [-1.0f32, 1.0] {
                let a = base + branch * PI / 4.0;
                p.line(
                    (bx, by),
                    (bx + a.cos() * size * 0.34, by + a.sin() * size * 0.34),
                    1.0,
                    color,
                );
            }
        }
    }
    circle_fill(p, cx, cy, size * 0.16, color);
}

fn paint_top_trim(p: &mut Painter<'_>, width: f32) {
    let red = Color::hex(0xd63a40).alpha(0.92);
    let white = Color::hex(0xffffff).alpha(0.92);
    let gold = Color::hex(0xd4af5f).alpha(0.92);
    // 2.5–3px 糖果条纹：红 7 / 白 6 / 金 3 / 白 6，与设计稿一致。
    let mut x = 0.0f32;
    while x < width {
        let stripes: [(f32, Color); 4] = [(7.0, red), (6.0, white), (3.0, gold), (6.0, white)];
        for (len, color) in stripes {
            let w = len.min(width - x).max(0.0);
            if w > 0.0 {
                p.rect(Rect::new(x, 0.0, w, 3.0), color);
            }
            x += len;
            if x >= width {
                break;
            }
        }
    }
    // 顶部积雪：淡蓝底影 + 一排白色雪团。
    p.rect(
        Rect::new(0.0, 2.6, width, 4.6),
        Color::hex(0xc8deee).alpha(0.42),
    );
    let mut cx = 6.0;
    let mut i = 0u32;
    while cx < width + 8.0 {
        let (r, cy) = if i % 3 == 0 {
            (4.2, 5.0)
        } else if i % 3 == 1 {
            (3.6, 4.8)
        } else {
            (4.0, 5.2)
        };
        circle_fill(p, cx, cy, r, Color::hex(0xffffff).alpha(0.92));
        cx += 19.0;
        i += 1;
    }
    p.line(
        (0.0, 7.9),
        (width, 7.9),
        0.8,
        Color::hex(0xb7d3e7).alpha(0.62),
    );
}

fn paint_corner_ornaments(p: &mut Painter<'_>) {
    let dark = Color::hex(0x17422f).alpha(0.82);
    let mid = Color::hex(0x26684b).alpha(0.82);
    let light = Color::hex(0x3a8063).alpha(0.76);
    let snow = Color::hex(0xffffff).alpha(0.86);
    let gold = Color::hex(0xe5c068);
    let gold_edge = Color::hex(0x9c7628);
    let red = Color::hex(0xd64545);
    let red_deep = Color::hex(0xb42d33);
    let pearl = Color::hex(0xdceaf3);
    let pearl_edge = Color::hex(0x9fb9c9);

    // 松枝主脉与分叉。
    let branches: [(&[(f32, f32)], f32, Color); 4] = [
        (
            &[(107.0, 2.0), (89.0, 8.0), (68.0, 18.0), (44.0, 32.0)],
            3.0,
            dark,
        ),
        (
            &[(107.0, 11.0), (91.0, 22.0), (77.0, 36.0), (60.0, 48.0)],
            2.4,
            mid,
        ),
        (&[(106.0, 24.0), (94.0, 34.0), (84.0, 44.0)], 2.0, light),
        (&[(108.0, 4.0), (96.0, 14.0), (88.0, 22.0)], 2.0, mid),
    ];
    for (points, width, color) in branches {
        for pair in points.windows(2) {
            p.line(pair[0], pair[1], width, color);
        }
    }

    // 松针：沿枝条两侧的短线。
    let needles: &[((f32, f32), (f32, f32), Color)] = &[
        ((88.0, 8.0), (84.0, 2.0), dark),
        ((82.0, 11.0), (80.0, 17.0), mid),
        ((74.0, 15.0), (68.0, 10.0), dark),
        ((68.0, 18.0), (68.0, 25.0), mid),
        ((60.0, 22.0), (53.0, 17.0), dark),
        ((54.0, 26.0), (50.0, 34.0), light),
        ((96.0, 18.0), (102.0, 20.0), mid),
        ((90.0, 24.0), (94.0, 31.0), dark),
        ((82.0, 31.0), (76.0, 27.0), mid),
        ((76.0, 37.0), (79.0, 44.0), dark),
        ((68.0, 43.0), (62.0, 39.0), light),
        ((98.0, 29.0), (104.0, 32.0), mid),
        ((92.0, 35.0), (94.0, 43.0), dark),
    ];
    for &(from, to, color) in needles {
        p.line(from, to, 1.5, color);
    }

    // 松枝上的薄雪。
    let snow_lines: &[((f32, f32), (f32, f32), f32)] = &[
        ((93.0, 5.6), (78.0, 12.4), 2.0),
        ((72.0, 16.0), (56.0, 25.0), 1.8),
        ((99.0, 19.0), (86.0, 27.0), 1.8),
        ((78.0, 34.0), (66.0, 43.0), 1.5),
        ((103.0, 27.0), (95.0, 32.0), 1.5),
    ];
    for &(from, to, width) in snow_lines {
        p.line(from, to, width, snow);
    }
    for &(x, y, r) in &[
        (86.0, 5.0, 1.7),
        (70.0, 12.0, 1.4),
        (58.0, 21.0, 1.5),
        (96.0, 16.0, 1.3),
        (78.0, 29.0, 1.2),
    ] {
        circle_fill(p, x, y, r, snow);
    }

    // 悬挂绳。
    let strings = [
        ((62.0, 22.0), (59.0, 43.0)),
        ((85.0, 23.0), (82.0, 45.0)),
        ((102.0, 21.0), (101.0, 38.0)),
    ];
    for (from, to) in strings {
        p.line(from, to, 1.1, Color::hex(0xc8a24b).alpha(0.85));
    }

    // 红金蝴蝶结。
    let mut bow = Path::new();
    bow.move_to(78.0, 20.0)
        .cubic_to(66.0, 8.0, 54.0, 12.0, 58.0, 22.0)
        .cubic_to(62.0, 28.0, 72.0, 24.0, 78.0, 21.0)
        .cubic_to(90.0, 8.0, 102.0, 12.0, 98.0, 22.0)
        .cubic_to(94.0, 28.0, 84.0, 24.0, 78.0, 21.0)
        .close();
    p.fill_path(&bow, FillRule::NonZero, Color::hex(0xc9353b).alpha(0.88));
    p.stroke_path(
        &bow,
        StrokeStyle::new(0.9).join(LineJoin::Round),
        Color::hex(0xf0d68a).alpha(0.86),
    );
    let mut tails = Path::new();
    tails
        .move_to(76.0, 22.0)
        .line_to(67.0, 36.0)
        .line_to(74.0, 33.0)
        .line_to(78.0, 23.0)
        .move_to(80.0, 22.0)
        .line_to(90.0, 36.0)
        .line_to(83.0, 33.0)
        .line_to(78.0, 23.0)
        .close();
    p.fill_path(&tails, FillRule::NonZero, red_deep.alpha(0.85));
    p.stroke_path(
        &tails,
        StrokeStyle::new(0.7).join(LineJoin::Round),
        Color::hex(0xf0d68a).alpha(0.75),
    );
    circle_fill(p, 78.0, 20.0, 4.2, Color::hex(0xd9383e).alpha(0.92));
    circle_fill(p, 76.8, 18.8, 1.4, Color::hex(0xffffff).alpha(0.6));

    // 三颗半透明圣诞球：金、绯红、珍珠。
    let draw_bauble =
        |p: &mut Painter<'_>, cx: f32, cy: f32, r: f32, base: Color, edge: Color, shine: Color| {
            p.rounded(
                Rect::new(cx - 3.4, cy - r - 4.0, 6.8, 5.0),
                1.4,
                gold.alpha(0.9),
            );
            p.circle((cx, cy), r, 0.8, edge.alpha(0.55));
            circle_fill(p, cx, cy, r - 0.6, base.alpha(0.86));
            circle_fill(p, cx - r * 0.32, cy - r * 0.34, r * 0.34, shine.alpha(0.55));
            circle_fill(
                p,
                cx - r * 0.38,
                cy - r * 0.42,
                r * 0.14,
                Color::hex(0xffffff).alpha(0.85),
            );
        };
    draw_bauble(p, 59.0, 52.0, 9.5, gold, gold_edge, Color::hex(0xfffbe8));
    draw_bauble(
        p,
        82.0,
        56.0,
        11.0,
        Color::hex(0xd9383e),
        Color::hex(0x7c151c),
        Color::hex(0xffb4b6),
    );
    draw_bauble(p, 101.0, 46.0, 8.5, pearl, pearl_edge, Color::hex(0xffffff));

    // 冬青果实。
    for &(x, y, r) in &[(43.0, 26.0, 3.2), (49.0, 29.0, 2.8), (44.0, 32.0, 2.6)] {
        circle_fill(p, x, y, r, red.alpha(0.88));
        circle_fill(
            p,
            x - r * 0.3,
            y - r * 0.3,
            r * 0.32,
            Color::hex(0xffffff).alpha(0.75),
        );
    }
    circle_fill(p, 43.0, 25.0, 1.8, light);
    circle_fill(p, 38.0, 29.0, 1.9, mid);
}

/// 活动标签顶部的静态积雪帽（冬青点缀）。
pub(super) fn tab_snow_cap(ui: &mut Ui<'_>) {
    ui.container(
        Style::row()
            .absolute()
            .left(4.0)
            .right(4.0)
            .top(-4.0)
            .h(10.0),
    )
    .children(|ui| {
        ui.canvas(Sizing::FILL, 10.0)
            .pointer_events_none()
            .paint(paint_tab_snow);
    });
}

fn paint_tab_snow(p: &mut Painter<'_>) {
    let (w, h) = p.size();
    let w = w.max(24.0);
    let h = h.max(8.0);
    let mut cap = Path::new();
    cap.move_to(0.0, 0.0)
        .line_to(w, 0.0)
        .line_to(w, h * 0.42)
        .cubic_to(w * 0.88, h * 0.82, w * 0.80, h * 0.66, w * 0.68, h * 0.42)
        .cubic_to(w * 0.58, h * 0.95, w * 0.42, h * 0.95, w * 0.34, h * 0.42)
        .cubic_to(w * 0.24, h * 0.74, w * 0.12, h * 0.72, 0.0, h * 0.42)
        .close();
    let stops = [
        ColorStop::new(Color::hex(0xffffff).alpha(0.96), 0.0),
        ColorStop::new(Color::hex(0xe9f3fb).alpha(0.9), 1.0),
    ];
    p.fill_path_gradient(
        &cap,
        FillRule::NonZero,
        GradientShape::Linear(180.0),
        &stops,
        Rect::new(0.0, 0.0, w, h),
    );
    p.stroke_path(
        &cap,
        StrokeStyle::new(0.7).join(LineJoin::Round),
        Color::hex(0xb7d3e7).alpha(0.78),
    );
    // 右侧的小冬青点缀。
    circle_fill(p, w - 13.0, 3.0, 1.5, Color::hex(0xd64545).alpha(0.9));
    circle_fill(p, w - 9.8, 2.6, 1.3, Color::hex(0xe8bf6c).alpha(0.9));
    p.line(
        (w - 16.0, 3.6),
        (w - 20.0, 5.2),
        1.2,
        Color::hex(0x3a8063).alpha(0.82),
    );
}
