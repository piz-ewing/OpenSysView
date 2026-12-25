mod china_red;
mod china_red_art;
mod christmas;
mod christmas_art;
mod classic;
mod cold_moon;
mod geek;
pub mod tokens;
mod utility;

pub use tokens::*;

use crate::ui::icons::Icons;
use cpui::{Appearance, Bitmap, Color, Theme, Ui};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

pub const PRESET_COLD_MOON: u8 = 0;
pub const PRESET_UTILITY: u8 = 1;
pub const PRESET_CLASSIC: u8 = 2;
pub const PRESET_GEEK: u8 = 3;
pub const PRESET_CHRISTMAS: u8 = 4;
pub const PRESET_CHINA_RED: u8 = 5;

static PRESET: AtomicU8 = AtomicU8::new(PRESET_COLD_MOON);
static DARK: AtomicBool = AtomicBool::new(false);
static FONT_COLOR: AtomicU32 = AtomicU32::new(u32::MAX);
static SPECS: OnceLock<[ThemeSpec; 12]> = OnceLock::new();

pub fn scale_factor(index: usize) -> f32 {
    match index {
        4 => 0.8,
        1 => 1.1,
        2 => 1.25,
        3 => 1.5,
        _ => 1.0,
    }
}

fn specs() -> &'static [ThemeSpec; 12] {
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
            china_red::spec(false),
            china_red::spec(true),
        ]
    })
}

fn normalize_preset(preset: u8) -> u8 {
    match preset {
        PRESET_UTILITY => PRESET_UTILITY,
        PRESET_CLASSIC => PRESET_CLASSIC,
        PRESET_GEEK => PRESET_GEEK,
        PRESET_CHRISTMAS => PRESET_CHRISTMAS,
        PRESET_CHINA_RED => PRESET_CHINA_RED,
        _ => PRESET_COLD_MOON,
    }
}

fn preset_index(preset: u8, dark: bool) -> usize {
    let base = match normalize_preset(preset) {
        PRESET_UTILITY => 2,
        PRESET_CLASSIC => 4,
        PRESET_GEEK => 6,
        PRESET_CHRISTMAS => 8,
        PRESET_CHINA_RED => 10,
        _ => 0,
    };
    base + usize::from(dark)
}

fn current_preset() -> u8 {
    PRESET.load(Ordering::Relaxed)
}

type WallpaperSpec = (&'static str, f32, cpui::WallpaperFit);
type MainOverlayFn = fn(&mut Ui<'_>, &ThemeSpec, &mut Icons);
type TabDecorFn = fn(&mut Ui<'_>);
type ButtonDecorFn = fn(&mut Ui<'_>, f32);
type PageBackgroundFn = fn(&mut Ui<'_>, &mut Icons);
type SelectedRowDecorFn = fn(&mut Ui<'_>, &mut Icons, f32, f32, f32);

/// 页面内标签（下划线式标签）的配色。
#[derive(Clone, Copy)]
pub struct PageTabColors {
    pub active: Color,
    pub inactive: Color,
    pub muted: Color,
    pub underline: Color,
}

/// 边框按钮角花所用的颜色。
#[derive(Clone, Copy)]
pub(super) struct ButtonPalette {
    background: Color,
    hover: Color,
    active: Color,
    border: Color,
    text: Color,
}

/// 标准按钮的角花与配色配置。
#[derive(Clone, Copy)]
pub(super) struct ButtonOrnamentSpec {
    sides: [&'static str; 2],
    side_width: f32,
    light: ButtonPalette,
    dark: ButtonPalette,
}

/// 主题预设自带的视觉能力表：调色板与绘制钩子全部由这张数据表提供，不在调用点按预设名判断。
#[derive(Clone, Copy)]
pub(super) struct PresetVisuals {
    titlebar_emblem: Option<&'static str>,
    titlebar_pattern: Option<&'static str>,
    menu_bar: Option<(MenuBarColors, MenuBarColors)>,
    table: Option<(TableColors, TableColors)>,
    toolbar_icons: Option<((Color, Color), (Color, Color))>,
    toolbar_pulse: Option<(ToolbarPulseColors, ToolbarPulseColors)>,
    titlebar_controls: Option<(TitleBarControlColors, TitleBarControlColors)>,
    sidebar_active_border: Option<(Color, Color)>,
    tabs_bar_lines: Option<((Color, Color), (Color, Color))>,
    page_tabs: Option<(PageTabColors, PageTabColors)>,
    statusbar_art: Option<(&'static str, f32)>,
    button_ornament: Option<ButtonOrnamentSpec>,
    button_decor: Option<ButtonDecorFn>,
    page_background: Option<PageBackgroundFn>,
    selected_row_decor: Option<SelectedRowDecorFn>,
    main_tabs_decor: Option<TabDecorFn>,
    idle_tab_decor: Option<TabDecorFn>,
}

impl PresetVisuals {
    pub(super) const EMPTY: PresetVisuals = PresetVisuals {
        titlebar_emblem: None,
        titlebar_pattern: None,
        menu_bar: None,
        table: None,
        toolbar_icons: None,
        toolbar_pulse: None,
        titlebar_controls: None,
        sidebar_active_border: None,
        tabs_bar_lines: None,
        page_tabs: None,
        statusbar_art: None,
        button_ornament: None,
        button_decor: None,
        page_background: None,
        selected_row_decor: None,
        main_tabs_decor: None,
        idle_tab_decor: None,
    };
}

fn pick<T: Copy>(pair: (T, T), dark: bool) -> T {
    if dark { pair.1 } else { pair.0 }
}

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
    visuals: PresetVisuals,
}

const fn assets(
    app_icon: &'static str,
    bitmap_icons: bool,
    wallpaper_light: Option<WallpaperSpec>,
    wallpaper_dark: Option<WallpaperSpec>,
    chrome_blur: f32,
    main_overlay: Option<MainOverlayFn>,
    active_tab_decor: Option<TabDecorFn>,
    visuals: PresetVisuals,
) -> PresetAssets {
    PresetAssets {
        app_icon,
        bitmap_icons,
        wallpaper_light,
        wallpaper_dark,
        chrome_blur,
        main_overlay,
        active_tab_decor,
        visuals,
    }
}

const PRESET_ASSETS: [PresetAssets; 6] = [
    assets(
        "icon.ico",
        false,
        None,
        None,
        0.0,
        None,
        None,
        PresetVisuals::EMPTY,
    ),
    assets(
        "icon.ico",
        false,
        None,
        None,
        0.0,
        None,
        None,
        PresetVisuals::EMPTY,
    ),
    assets(
        "icon.ico",
        true,
        None,
        None,
        0.0,
        None,
        None,
        PresetVisuals::EMPTY,
    ),
    assets(
        "icon.ico",
        false,
        None,
        None,
        0.0,
        None,
        None,
        PresetVisuals::EMPTY,
    ),
    assets(
        "icons/theme/christmas/icon.ico",
        false,
        Some((
            "icons/theme/christmas/bg_light.png",
            0.30,
            cpui::WallpaperFit::Fill,
        )),
        Some((
            "icons/theme/christmas/bg_dark.png",
            0.34,
            cpui::WallpaperFit::Fill,
        )),
        6.0,
        Some(christmas_art::main_overlay),
        Some(christmas_art::tab_snow_cap),
        PresetVisuals::EMPTY,
    ),
    assets(
        "icons/theme/china_red/icon.ico",
        false,
        None,
        None,
        0.0,
        Some(china_red_art::main_overlay),
        Some(china_red_art::tab_gilt_cloud),
        china_red::VISUALS,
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
pub fn paint_main_overlay(ui: &mut Ui<'_>, icons: &mut Icons) {
    if let Some(overlay) = preset_assets(current_preset()).main_overlay {
        let spec = spec();
        overlay(ui, &spec, icons);
    }
}

/// 主题自带的边框按钮装饰；没有该装饰的主题不做任何事。
pub fn paint_button_decor(ui: &mut Ui<'_>, height: f32) {
    if let Some(decor) = preset_assets(current_preset()).visuals.button_decor {
        decor(ui, height);
    }
}

/// Decorative cloud-line pattern shown in the title bar just left of the window controls.
pub fn titlebar_pattern_asset() -> Option<&'static str> {
    preset_assets(current_preset()).visuals.titlebar_pattern
}

/// Installs or clears the corner ornament used by every standard CPUI button.
pub fn sync_button_ornament(ui: &mut Ui<'_>, icons: &mut Icons) {
    let dark = DARK.load(Ordering::Relaxed);
    let visuals = preset_assets(current_preset()).visuals;
    let key = visuals.button_ornament.map_or(u16::MAX, |_| {
        u16::from(current_preset()) * 2 + u16::from(dark)
    });
    let changed = ui.local_mut(
        ("button_ornament_state",),
        || u16::MAX,
        |last| {
            if *last == key {
                false
            } else {
                *last = key;
                true
            }
        },
    );
    if !changed {
        return;
    }
    let Some(spec) = visuals.button_ornament else {
        ui.set_button_ornament(None);
        return;
    };
    let Some(sides) = (|| Some([icons.get(spec.sides[0])?, icons.get(spec.sides[1])?]))() else {
        ui.set_button_ornament(None);
        return;
    };
    let palette = pick((spec.light, spec.dark), dark);
    ui.set_button_ornament(Some(cpui::ButtonOrnament {
        sides,
        side_width: spec.side_width,
        background: palette.background,
        hover: palette.hover,
        active: palette.active,
        border: palette.border,
        text: palette.text,
    }));
}

/// 状态栏底图：中国红主题的右下祥云。由状态栏自身绘制在内容下方，不占用浮层。
pub struct StatusbarArt {
    pub bitmap: Bitmap,
    pub width: f32,
    pub height: f32,
}

/// Returns the status bar background artwork and its logical size for the active preset.
pub fn statusbar_art(icons: &mut Icons, height: f32) -> Option<StatusbarArt> {
    let (path, aspect) = preset_assets(current_preset()).visuals.statusbar_art?;
    let bitmap = icons.get(path)?;
    let height = height.max(8.0);
    Some(StatusbarArt {
        bitmap,
        width: height * aspect,
        height,
    })
}

/// 侧边栏选中项的描边颜色；没有该样式的主题返回 `None`。
pub fn sidebar_active_border() -> Option<Color> {
    let pair = preset_assets(current_preset())
        .visuals
        .sidebar_active_border?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
}

/// 主标签栏右上角的装饰；没有该装饰的主题不做任何事。
pub fn paint_main_tabs_lantern(ui: &mut Ui<'_>) {
    if let Some(decor) = preset_assets(current_preset()).visuals.main_tabs_decor {
        decor(ui);
    }
}

/// 页面内容区的静态背景装饰（例如龙纹水印）。没有背景装饰的主题不做任何事。
pub fn paint_page_background(ui: &mut Ui<'_>, icons: &mut Icons) {
    if let Some(decor) = preset_assets(current_preset()).visuals.page_background {
        decor(ui, icons);
    }
}

/// 选中行两端的装饰；没有该装饰的主题不做任何事。
pub fn paint_selected_row_ornament(
    ui: &mut Ui<'_>,
    icons: &mut Icons,
    left: f32,
    width: f32,
    height: f32,
) {
    if let Some(decor) = preset_assets(current_preset()).visuals.selected_row_decor {
        decor(ui, icons, left, width, height);
    }
}

/// 活动标签的主题装饰（例如积雪帽）。没有该装饰的主题不做任何事。
pub fn paint_active_tab_decor(ui: &mut Ui<'_>) {
    if let Some(decor) = preset_assets(current_preset()).active_tab_decor {
        decor(ui);
    }
}

/// 标签页装饰：活动标签使用主题的活动装饰，普通标签使用主题的普通标签装饰。
pub fn paint_tab_decor(ui: &mut Ui<'_>, active: bool) {
    if active {
        paint_active_tab_decor(ui);
    } else if let Some(decor) = preset_assets(current_preset()).visuals.idle_tab_decor {
        decor(ui);
    }
}

/// 标签栏上下沿细线；没有该样式的主题返回 `None`。
pub fn tabs_bar_lines() -> Option<(Color, Color)> {
    let pair = preset_assets(current_preset()).visuals.tabs_bar_lines?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
}

/// 下划线式页面标签的配色；没有自定义配色的主题使用默认主题色。
pub fn page_tab_colors() -> Option<PageTabColors> {
    let pair = preset_assets(current_preset()).visuals.page_tabs?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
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

/// Colors used by the menu bar when a preset wants its own chrome palette.
#[derive(Clone, Copy)]
pub struct MenuBarColors {
    pub bg: Color,
    pub fg: Color,
    pub hover_bg: Color,
    pub border: Color,
}

/// Colors used by tables when a preset wants its own header and selected-row palette.
#[derive(Clone, Copy)]
pub struct TableColors {
    pub header_bg: Color,
    pub header_fg: Color,
    pub header_divider: Color,
    pub selected_bg: Color,
    pub selected_fg: Color,
    /// Overlay drawn over a hovered row (for rows that already have their own background).
    pub hover_bg: Color,
}

/// Colors used by the framed window controls of the title bar.
#[derive(Clone, Copy)]
pub struct TitleBarControlColors {
    pub bg: Color,
    pub border: Color,
    pub hover_bg: Color,
    pub active_bg: Color,
    pub icon: Color,
}

/// Colors used while the toolbar administrator shield pulses for a passive permission hint.
#[derive(Clone, Copy)]
pub struct ToolbarPulseColors {
    pub icon: Color,
    pub background: Color,
    pub border: Color,
}

/// Menu bar palette override for the active preset.
pub fn menu_bar_colors() -> Option<MenuBarColors> {
    let pair = preset_assets(current_preset()).visuals.menu_bar?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
}

/// Table palette override for the active preset.
pub fn table_colors() -> Option<TableColors> {
    let pair = preset_assets(current_preset()).visuals.table?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
}

/// Icon colors for the toolbar when the preset uses a colored toolbar.
pub fn toolbar_icon_colors() -> Option<(Color, Color)> {
    let pair = preset_assets(current_preset()).visuals.toolbar_icons?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
}

/// Pulse colors for the administrator shield when the preset toolbar needs its own contrast.
pub fn toolbar_pulse_colors() -> Option<ToolbarPulseColors> {
    let pair = preset_assets(current_preset()).visuals.toolbar_pulse?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
}

/// Framed title bar window-control palette for presets that draw bordered buttons.
pub fn titlebar_control_colors() -> Option<TitleBarControlColors> {
    let pair = preset_assets(current_preset()).visuals.titlebar_controls?;
    Some(pick(pair, DARK.load(Ordering::Relaxed)))
}

/// Decorative emblem asset shown after the title bar text, if the preset has one.
pub fn titlebar_emblem_asset() -> Option<&'static str> {
    preset_assets(current_preset()).visuals.titlebar_emblem
}

fn preset_theme(preset: u8, dark: bool) -> Theme {
    match normalize_preset(preset) {
        PRESET_UTILITY => utility::theme(dark),
        PRESET_CLASSIC => classic::theme(dark),
        PRESET_GEEK => geek::theme(dark),
        PRESET_CHRISTMAS => christmas::theme(dark),
        PRESET_CHINA_RED => china_red::theme(dark),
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
            ("china_red", china_red::spec(false), china_red::spec(true)),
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
        assert_eq!(christmas.app_icon, "icons/theme/christmas/icon.ico");
        assert!(christmas.wallpaper_light.is_some());
        assert!(christmas.wallpaper_dark.is_some());
        assert!(christmas.main_overlay.is_some());
        assert!(christmas.active_tab_decor.is_some());
        assert!(christmas.chrome_blur > 0.0);
        let china_red = preset_assets(PRESET_CHINA_RED);
        assert_eq!(china_red.app_icon, "icons/theme/china_red/icon.ico");
        assert!(china_red.wallpaper_light.is_none());
        assert!(china_red.wallpaper_dark.is_none());
        assert!(china_red.main_overlay.is_some());
        assert!(china_red.active_tab_decor.is_some());
        assert_eq!(china_red.chrome_blur, 0.0);
        let cold = preset_assets(PRESET_COLD_MOON).visuals;
        assert!(cold.button_ornament.is_none());
        assert!(cold.page_background.is_none());
        assert!(cold.menu_bar.is_none());
        assert!(cold.page_tabs.is_none());
        let red = china_red.visuals;
        assert!(red.button_ornament.is_some());
        assert!(red.page_background.is_some());
        assert!(red.selected_row_decor.is_some());
        assert!(red.button_decor.is_some());
        assert!(red.main_tabs_decor.is_some());
        assert!(red.idle_tab_decor.is_some());
        assert!(red.menu_bar.is_some());
        assert!(red.table.is_some());
        assert!(red.toolbar_pulse.is_some());
        assert!(red.page_tabs.is_some());
        assert!(red.titlebar_emblem.is_some());
        assert!(red.titlebar_pattern.is_some());
        assert!(red.statusbar_art.is_some());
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
        assert_eq!(normalize_preset(PRESET_CHINA_RED), PRESET_CHINA_RED);
        assert_eq!(normalize_preset(99), PRESET_COLD_MOON);
        assert_eq!(
            uses_classic_bitmap_icons(),
            matches!(current_preset(), PRESET_CLASSIC)
        );
    }
}
