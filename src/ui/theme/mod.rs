mod christmas;
mod christmas_art;
mod classic;
mod cold_moon;
mod geek;
pub mod tokens;
mod utility;

pub use tokens::*;

use cpui::{Appearance, Color, Theme, Ui};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

pub const PRESET_COLD_MOON: u8 = 0;
pub const PRESET_UTILITY: u8 = 1;
pub const PRESET_CLASSIC: u8 = 2;
pub const PRESET_GEEK: u8 = 3;
pub const PRESET_CHRISTMAS: u8 = 4;

static PRESET: AtomicU8 = AtomicU8::new(PRESET_COLD_MOON);
static DARK: AtomicBool = AtomicBool::new(false);
static FONT_COLOR: AtomicU32 = AtomicU32::new(u32::MAX);
static SPECS: OnceLock<[ThemeSpec; 10]> = OnceLock::new();

pub fn scale_factor(index: usize) -> f32 {
    match index {
        4 => 0.8,
        1 => 1.1,
        2 => 1.25,
        3 => 1.5,
        _ => 1.0,
    }
}

fn specs() -> &'static [ThemeSpec; 10] {
    SPECS.get_or_init(|| {
        [
            cold_moon::spec(false),
            cold_moon::spec(true),
            utility::spec(false),
            utility::spec(true),
            classic::spec(false),
            classic::spec(true),
            geek::spec(false),
            geek::spec(true),
            christmas::spec(false),
            christmas::spec(true),
        ]
    })
}

fn normalize_preset(preset: u8) -> u8 {
    match preset {
        PRESET_UTILITY => PRESET_UTILITY,
        PRESET_CLASSIC => PRESET_CLASSIC,
        PRESET_GEEK => PRESET_GEEK,
        PRESET_CHRISTMAS => PRESET_CHRISTMAS,
        _ => PRESET_COLD_MOON,
    }
}

fn preset_index(preset: u8, dark: bool) -> usize {
    let base = match normalize_preset(preset) {
        PRESET_UTILITY => 2,
        PRESET_CLASSIC => 4,
        PRESET_GEEK => 6,
        PRESET_CHRISTMAS => 8,
        _ => 0,
    };
    base + usize::from(dark)
}

fn current_preset() -> u8 {
    PRESET.load(Ordering::Relaxed)
}

type WallpaperSpec = (&'static str, f32, cpui::WallpaperFit);
type MainOverlayFn = fn(&mut Ui<'_>, &ThemeSpec);
type TabDecorFn = fn(&mut Ui<'_>);

/// 每个主题预设自带的资源与可选外壳装饰，独立于配色/尺寸 tokens。
#[derive(Clone, Copy)]
struct PresetAssets {
    app_icon: &'static str,
    bitmap_icons: bool,
    wallpaper_light: Option<WallpaperSpec>,
    wallpaper_dark: Option<WallpaperSpec>,
    chrome_blur: f32,
    main_overlay: Option<MainOverlayFn>,
    active_tab_decor: Option<TabDecorFn>,
}

const fn assets(
    app_icon: &'static str,
    bitmap_icons: bool,
    wallpaper_light: Option<WallpaperSpec>,
    wallpaper_dark: Option<WallpaperSpec>,
    chrome_blur: f32,
    main_overlay: Option<MainOverlayFn>,
    active_tab_decor: Option<TabDecorFn>,
) -> PresetAssets {
    PresetAssets {
        app_icon,
        bitmap_icons,
        wallpaper_light,
        wallpaper_dark,
        chrome_blur,
        main_overlay,
        active_tab_decor,
    }
}

const PRESET_ASSETS: [PresetAssets; 5] = [
    assets("icon.ico", false, None, None, 0.0, None, None),
    assets("icon.ico", false, None, None, 0.0, None, None),
    assets("icon.ico", true, None, None, 0.0, None, None),
    assets("icon.ico", false, None, None, 0.0, None, None),
    assets(
        "icons/theme/christmas_icon.ico",
        false,
        Some((
            "icons/theme/christmas_bg_light.png",
            0.30,
            cpui::WallpaperFit::Fill,
        )),
        Some((
            "icons/theme/christmas_bg_dark.png",
            0.34,
            cpui::WallpaperFit::Fill,
        )),
        6.0,
        Some(christmas_art::main_overlay),
        Some(christmas_art::tab_snow_cap),
    ),
];

fn preset_assets(preset: u8) -> &'static PresetAssets {
    let index = usize::from(normalize_preset(preset)).min(PRESET_ASSETS.len() - 1);
    &PRESET_ASSETS[index]
}

pub fn uses_classic_bitmap_icons() -> bool {
    preset_assets(current_preset()).bitmap_icons
}

/// 主题自绘窗口栏的毛玻璃背景模糊半径（逻辑像素）；非玻璃主题为 0。
pub fn chrome_blur() -> f32 {
    preset_assets(current_preset()).chrome_blur
}

/// 当前主题在标题栏与关于窗口使用的应用图标资源路径。
pub fn app_icon_asset() -> &'static str {
    preset_assets(current_preset()).app_icon
}

/// 指定预设的应用图标资源路径，供窗口创建前选择系统窗口图标。
pub fn app_icon_asset_for_preset(preset: u8) -> &'static str {
    preset_assets(preset).app_icon
}

/// 主窗口的主题前景装饰（例如节日灯带、落雪与挂件）。
/// 没有前景装饰的主题调用后不做任何事，不参与布局也不接收输入。
pub fn paint_main_overlay(ui: &mut Ui<'_>) {
    if let Some(overlay) = preset_assets(current_preset()).main_overlay {
        let spec = spec();
        overlay(ui, &spec);
    }
}

/// 活动标签的主题装饰（例如积雪帽）。没有该装饰的主题不做任何事。
pub fn paint_active_tab_decor(ui: &mut Ui<'_>) {
    if let Some(decor) = preset_assets(current_preset()).active_tab_decor {
        decor(ui);
    }
}

/// Returns the wallpaper image, opacity and fit for the active preset, if it has one.
pub fn wallpaper_spec() -> Option<WallpaperSpec> {
    let assets = preset_assets(current_preset());
    if DARK.load(Ordering::Relaxed) {
        assets.wallpaper_dark
    } else {
        assets.wallpaper_light
    }
}

pub fn spec() -> ThemeSpec {
    let idx = preset_index(current_preset(), DARK.load(Ordering::Relaxed));
    let mut spec = specs()[idx];
    if let Some(rgb) = font_color_override() {
        apply_spec_font_color(&mut spec, Color::hex(rgb));
    }
    spec
}

fn font_color_override() -> Option<u32> {
    let raw = FONT_COLOR.load(Ordering::Relaxed);
    (raw != u32::MAX).then_some(raw)
}

fn apply_spec_font_color(spec: &mut ThemeSpec, color: Color) {
    spec.titlebar.fg = color;
    spec.titlebar.close_icon = color;
    spec.tabs.idle_text = color;
    spec.tabs.active_text = color;
    spec.sidebar.text = color;
    spec.sidebar.active_fg = color;
    spec.grid.text = color;
    spec.footer.percent_color = color;
    spec.footer.button_text = color;
    spec.statusbar.fg = color;
    spec.statusbar.icon_color = color;
}

fn preset_theme(preset: u8, dark: bool) -> Theme {
    match normalize_preset(preset) {
        PRESET_UTILITY => utility::theme(dark),
        PRESET_CLASSIC => classic::theme(dark),
        PRESET_GEEK => geek::theme(dark),
        PRESET_CHRISTMAS => christmas::theme(dark),
        _ => cold_moon::theme(dark),
    }
}

pub fn startup_theme(mode: u8, preset: u8) -> Theme {
    let dark = mode == 2;
    let mut theme = preset_theme(preset, dark);
    if let Some(rgb) = font_color_override() {
        apply_theme_font_color(&mut theme, Color::hex(rgb));
    }
    theme
}

fn apply_theme_font_color(theme: &mut Theme, color: Color) {
    theme.foreground = color;
    theme.secondary_foreground = color;
    theme.muted_foreground = color.mix(theme.background, 0.45);
}

pub fn apply(ui: &mut Ui<'_>, mode: u8, preset: u8, scale_index: usize, font_color: Option<u32>) {
    let preset = normalize_preset(preset);
    let dark = mode == 2;
    PRESET.store(preset, Ordering::Relaxed);
    DARK.store(dark, Ordering::Relaxed);
    FONT_COLOR.store(font_color.unwrap_or(u32::MAX), Ordering::Relaxed);
    let color_key = font_color.map_or(0, |rgb| (rgb & 0x00ff_ffff) | 0x0100_0000);
    let desired = (u64::from(mode) << 32)
        | (u64::from(preset) << 28)
        | ((scale_index as u64 & 0x7) << 25)
        | u64::from(color_key);
    let changed = ui.local_mut(
        ("opensysview-theme-applied",),
        || u64::MAX,
        |applied| {
            if *applied == desired {
                false
            } else {
                *applied = desired;
                true
            }
        },
    );
    if !changed {
        return;
    }
    let mut theme = preset_theme(preset, dark);
    if let Some(rgb) = font_color {
        apply_theme_font_color(&mut theme, Color::hex(rgb));
    }
    // 关闭弹出菜单的淡入淡出，避免菜单关闭后的淡出帧错位到窗口左上角。
    theme = theme.with_motion_effect(cpui::MotionEffect::Popup, false);
    ui.set_theme(theme);
    ui.set_zoom(scale_factor(scale_index));
    ui.set_appearance(match mode {
        1 => Appearance::Light,
        2 => Appearance::Dark,
        _ => Appearance::System,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_preset_has_distinct_dark_chrome_surface() {
        let presets = [
            ("cold_moon", cold_moon::spec(false), cold_moon::spec(true)),
            ("geek", geek::spec(false), geek::spec(true)),
            ("utility", utility::spec(false), utility::spec(true)),
            ("classic", classic::spec(false), classic::spec(true)),
            ("christmas", christmas::spec(false), christmas::spec(true)),
        ];
        for (name, light, dark) in presets {
            assert_ne!(
                light.titlebar.bg, dark.titlebar.bg,
                "{name}: dark titlebar inherited light background"
            );
            assert_ne!(
                light.tabs.bar_bg, dark.tabs.bar_bg,
                "{name}: dark tabs inherited light bar background"
            );
            assert_ne!(
                light.sidebar.bg, dark.sidebar.bg,
                "{name}: dark sidebar inherited light background"
            );
            assert_ne!(
                light.toolbar.bg, dark.toolbar.bg,
                "{name}: dark toolbar inherited light background"
            );
        }
    }

    #[test]
    fn preset_assets_route_icons_wallpapers_and_decorations_by_table() {
        let christmas = preset_assets(PRESET_CHRISTMAS);
        assert_eq!(christmas.app_icon, "icons/theme/christmas_icon.ico");
        assert!(christmas.wallpaper_light.is_some());
        assert!(christmas.wallpaper_dark.is_some());
        assert!(christmas.main_overlay.is_some());
        assert!(christmas.active_tab_decor.is_some());
        assert!(christmas.chrome_blur > 0.0);
        for preset in [
            PRESET_COLD_MOON,
            PRESET_UTILITY,
            PRESET_CLASSIC,
            PRESET_GEEK,
        ] {
            let assets = preset_assets(preset);
            assert_eq!(assets.app_icon, "icon.ico");
            assert!(assets.wallpaper_light.is_none());
            assert!(assets.main_overlay.is_none());
            assert_eq!(assets.chrome_blur, 0.0);
        }
        assert!(preset_assets(PRESET_CLASSIC).bitmap_icons);
    }

    #[test]
    fn presets_map_to_distinct_specs_and_names() {
        assert_eq!(normalize_preset(PRESET_COLD_MOON), PRESET_COLD_MOON);
        assert_eq!(normalize_preset(PRESET_UTILITY), PRESET_UTILITY);
        assert_eq!(normalize_preset(PRESET_CLASSIC), PRESET_CLASSIC);
        assert_eq!(normalize_preset(PRESET_GEEK), PRESET_GEEK);
        assert_eq!(normalize_preset(PRESET_CHRISTMAS), PRESET_CHRISTMAS);
        assert_eq!(normalize_preset(99), PRESET_COLD_MOON);
        assert_eq!(
            uses_classic_bitmap_icons(),
            matches!(current_preset(), PRESET_CLASSIC)
        );
    }
}
