use super::tokens::*;
use super::{MenuBarColors, PageTabColors, PresetVisuals, TableColors, ToolbarPulseColors};
use cpui::{Color, FontWeight, Theme};

/// 涂鸦主题的全部视觉能力与配色表，由主题数据表按预设路由，不在调用点判断预设名。
pub(super) const VISUALS: PresetVisuals = PresetVisuals {
    titlebar_emblem: None,
    titlebar_pattern: None,
    menu_bar: Some((
        MenuBarColors {
            bg: Color::hex(0xe9ecf8).alpha(0.0),
            fg: Color::hex(0x272a45),
            hover_bg: Color::hex(0xe36db6).alpha(0.16),
            border: Color::hex(0xd5d9ef).alpha(0.75),
        },
        MenuBarColors {
            bg: Color::hex(0x191726).alpha(0.0),
            fg: Color::hex(0xece8f7),
            hover_bg: Color::hex(0xef7fbd).alpha(0.20),
            border: Color::hex(0x443e5c).alpha(0.85),
        },
    )),
    table: Some((
        TableColors {
            header_bg: Color::hex(0xf4f5ff).alpha(0.68),
            header_fg: Color::hex(0x272a45),
            header_divider: Color::hex(0xd3d7ee),
            selected_fg: Color::hex(0x1f2138),
            selected_opacity: 0.42,
            hover_bg: Color::hex(0xe36db6).alpha(0.20),
        },
        TableColors {
            header_bg: Color::hex(0x262338).alpha(0.80),
            header_fg: Color::hex(0xeeebf8),
            header_divider: Color::hex(0x454059),
            selected_fg: Color::hex(0xffffff),
            selected_opacity: 0.45,
            hover_bg: Color::hex(0xef7fbd).alpha(0.36),
        },
    )),
    toolbar_icons: Some((
        (Color::hex(0x3e2d55), Color::hex(0xdc55a0)),
        (Color::hex(0xebe4f7), Color::hex(0xff9ed2)),
    )),
    toolbar_pulse: Some((
        ToolbarPulseColors {
            icon: Color::hex(0xffffff),
            background: Color::hex(0xe36db6).alpha(0.36),
            border: Color::hex(0xdc55a0),
        },
        ToolbarPulseColors {
            icon: Color::hex(0xffffff),
            background: Color::hex(0xef7fbd).alpha(0.40),
            border: Color::hex(0xffa8d8),
        },
    )),
    titlebar_controls: None,
    sidebar_active_border: Some((Color::hex(0xf4d4ee), Color::hex(0xef7fbd))),
    tabs_bar_lines: Some((
        (
            Color::hex(0xffffff).alpha(0.70),
            Color::hex(0xe36db6).alpha(0.90),
        ),
        (
            Color::hex(0xd5d0f0).alpha(0.20),
            Color::hex(0xef7fbd).alpha(0.72),
        ),
    )),
    tabs_active_gradient: Some((
        (
            Color::hex(0xf795c9),
            Color::hex(0xea6db5),
            Color::hex(0xdc57a3),
        ),
        (
            Color::hex(0xf9a0d2),
            Color::hex(0xea73b8),
            Color::hex(0xd05b9e),
        ),
    )),
    page_tabs: Some((
        PageTabColors {
            active: Color::hex(0xb83f8c),
            inactive: Color::hex(0x676c8f),
            muted: Color::hex(0x9a9fbd),
            underline: Color::hex(0xe36db6),
        },
        PageTabColors {
            active: Color::hex(0xf6a2d3),
            inactive: Color::hex(0xc6c0d9),
            muted: Color::hex(0x8a849f),
            underline: Color::hex(0xef7fbd),
        },
    )),
    statusbar_art: None,
    button_ornament: None,
    button_decor: None,
    page_background: None,
    page_surface_alpha: Some((0.40, 0.68)),
    main_tabs_decor: None,
    idle_tab_decor: None,
};

// 涂鸦：粉白晨雾底、玫粉强调与墨紫文字，整幅插画铺在底层，界面用半透明白纱与粉线叠出街头贴纸感；
// 深色模式为墨紫夜幕底配亮玫粉强调。

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        t.background = Color::hex(0x15131f);
        t.foreground = Color::hex(0xeeeaf7);
        t.surface = Color::hex(0x1c1a2a);
        t.muted = Color::hex(0x252336);
        t.muted_foreground = Color::hex(0xa09fb8);
        t.border = Color::hex(0x36334a);
        t.border_strong = Color::hex(0x514c69);
        t.accent = Color::hex(0xef7fbd);
        t.accent_hover = Color::hex(0xff9ed0);
        t.accent_active = Color::hex(0xd966a8);
        t.accent_foreground = Color::hex(0x24101f);
        t.secondary = Color::hex(0x28253c);
        t.secondary_foreground = Color::hex(0xeeeaf7);
        t.danger = Color::hex(0xff6b85);
        t.success = Color::hex(0x5fd0ad);
        t.warning = Color::hex(0xf0bd63);
        t.ring = t.accent.alpha(0.38);
        t.selection = t.accent.alpha(0.32);
        t.disabled_opacity = 0.60;
        t.control_height_sm = 24.0;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xe9ecf8);
        t.foreground = Color::hex(0x1e1f33);
        t.surface = Color::hex(0xf2f4fe);
        t.muted = Color::hex(0xebeef9);
        t.muted_foreground = Color::hex(0x74789a);
        t.border = Color::hex(0xd8dbf0);
        t.border_strong = Color::hex(0xbcc1de);
        t.accent = Color::hex(0xdc55a0);
        t.accent_hover = Color::hex(0xec72b6);
        t.accent_active = Color::hex(0xc2428b);
        t.accent_foreground = Color::hex(0xffffff);
        t.secondary = Color::hex(0xe2e6f7);
        t.secondary_foreground = Color::hex(0x232544);
        t.danger = Color::hex(0xc43a5a);
        t.success = Color::hex(0x2f8a72);
        t.warning = Color::hex(0xc2882b);
        t.ring = t.accent.alpha(0.30);
        t.selection = t.accent.alpha(0.26);
        t.disabled_opacity = 0.62;
        t.control_height_sm = 24.0;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    }
}

pub fn spec(dark: bool) -> ThemeSpec {
    let t = theme(dark);
    if dark {
        ThemeSpec {
            titlebar: TitleBarStyle {
                height: 32.0,
                pad_left: 10.0,
                close_width: 44.0,
                title_size: 12.0,
                bg: Color::hex(0x15131f).alpha(0.0),
                fg: Color::hex(0xeeeaf7),
                close_hover_bg: Color::hex(0xef7fbd).alpha(0.85),
                close_active_bg: Color::hex(0xd966a8),
                close_icon: Color::hex(0xdcc7dc),
                close_icon_hover: Color::hex(0xffffff),
            },
            toolbar: ToolbarStyle {
                height: 36.0,
                pad_x: 10.0,
                gap: 2.0,
                bg: Color::hex(0x15131f).alpha(0.0),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: Color::hex(0x454059),
                separator_gap: 6.0,
                button_width: 30.0,
                button_height: 28.0,
                button_radius: 7.0,
                button_hover_bg: Color::hex(0xffffff).alpha(0.10),
                button_hover_border: Color::hex(0xef7fbd).alpha(0.70),
                button_checked_bg: Color::hex(0xef7fbd).alpha(0.22),
                button_checked_border: Color::hex(0xef7fbd),
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0x191726).alpha(0.72),
                bar_height: 36.0,
                bar_pad_x: 10.0,
                gap: 5.0,
                idle_bg: Color::hex(0xffffff).alpha(0.08),
                idle_border: Color::hex(0xd5d0f0).alpha(0.22),
                idle_text: Color::hex(0xe6e1f4),
                hover_bg: Color::hex(0xffffff).alpha(0.15),
                hover_border: Color::hex(0xef7fbd),
                active_bg: Color::hex(0xe868a6),
                active_border: Color::hex(0xffc6e6),
                active_text: Color::hex(0xffffff),
                idle_height: 26.0,
                active_height: 29.0,
                pad_x_idle: 14.0,
                pad_x_active: 16.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                radius: 9.0,
                shadow_alpha: 0.0,
            },
            sidebar: SidebarStyle {
                boxed: false,
                divider: true,
                width: 156.0,
                pad_y: 6.0,
                pad_x: 8.0,
                gap: 4.0,
                item_height: 30.0,
                item_px: 12.0,
                item_radius: 7.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0x191726).alpha(0.82),
                outer_bg: Color::hex(0x191726).alpha(0.82),
                box_border: Color::hex(0x2a273b),
                active_bg: Color::hex(0xd966a8),
                active_fg: Color::hex(0xffffff),
                hover_bg: Color::hex(0x272336),
                text: Color::hex(0xece8f7),
                muted_text: Color::hex(0x9693ad),
            },
            grid: GridStyle {
                area_pad_x: 16.0,
                area_pad_y: 14.0,
                row_gap: 8.0,
                col_gap: 10.0,
                fixed_width: Some(130.0),
                button_height: 30.0,
                button_px: 9.0,
                button_gap: 7.0,
                button_radius: 7.0,
                bg: t.surface,
                border: Color::hex(0x36334a),
                text: t.foreground,
                hover_bg: Color::hex(0x242134),
                hover_border: t.accent,
                font_size: 12.0,
                icon_physical: Some(16.0),
            },
            footer: FooterStyle {
                height: 40.0,
                pad_x: 12.0,
                gap: 10.0,
                percent_width: 48.0,
                percent_size: 12.0,
                percent_color: Color::hex(0xaaa6c2),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 7.0,
                button_bg: Color::hex(0x262338),
                button_border: Color::hex(0x3b3750),
                button_text: Color::hex(0xece8f7),
                button_hover_bg: Color::hex(0x2c2940),
                button_hover_border: Color::hex(0xef7fbd),
                button_disabled_bg: Color::hex(0x1e1c2d),
                button_disabled_border: Color::hex(0x2c2940),
                button_disabled_text: Color::hex(0x8a849f),
            },
            statusbar: StatusbarStyle {
                height: 28.0,
                pad_x: 12.0,
                gap: 10.0,
                top_line: Some(Color::hex(0xef7fbd).alpha(0.55)),
                bg: Color::hex(0x191726).alpha(0.78),
                fg: Color::hex(0xe9dcea),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0xbdb6d8),
                icon_active_color: Color::hex(0xffd2ee),
                icon_active_bg: Color::hex(0xef7fbd).alpha(0.26),
                icon_active_border: Some(Color::hex(0xef7fbd)),
                icon_hover_bg: Color::hex(0xffffff).alpha(0.08),
                icon_box: 20.0,
                icon_box_radius: 6.0,
                icon_size: 12.0,
                divider_color: Color::hex(0x443e5c),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: Color::hex(0x221f33),
                card_border: Color::hex(0x37334c),
                icon_size: 32.0,
                icon_in_physical_pixels: true,
            },
        }
    } else {
        ThemeSpec {
            titlebar: TitleBarStyle {
                height: 32.0,
                pad_left: 10.0,
                close_width: 44.0,
                title_size: 12.0,
                bg: Color::hex(0xe9ecf8).alpha(0.0),
                fg: Color::hex(0x232038),
                close_hover_bg: Color::hex(0xe36db6).alpha(0.75),
                close_active_bg: Color::hex(0xdc55a0),
                close_icon: Color::hex(0x2e304c),
                close_icon_hover: Color::hex(0xffffff),
            },
            toolbar: ToolbarStyle {
                height: 36.0,
                pad_x: 10.0,
                gap: 2.0,
                bg: Color::hex(0xe9ecf8).alpha(0.0),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: Color::hex(0xcbd0e9).alpha(0.75),
                separator_gap: 6.0,
                button_width: 30.0,
                button_height: 28.0,
                button_radius: 7.0,
                button_hover_bg: Color::hex(0xffffff).alpha(0.50),
                button_hover_border: Color::hex(0xe39ccb),
                button_checked_bg: Color::hex(0xffffff).alpha(0.62),
                button_checked_border: Color::hex(0xdc55a0),
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0xeef0fd).alpha(0.38),
                bar_height: 36.0,
                bar_pad_x: 10.0,
                gap: 5.0,
                idle_bg: Color::hex(0xf2f4ff).alpha(0.56),
                idle_border: Color::hex(0xd4d8ee),
                idle_text: Color::hex(0x272a45),
                hover_bg: Color::hex(0xf7f8ff).alpha(0.82),
                hover_border: Color::hex(0xd996c8),
                active_bg: Color::hex(0xea6db5),
                active_border: Color::hex(0xf4c7e4),
                active_text: Color::hex(0xffffff),
                idle_height: 26.0,
                active_height: 29.0,
                pad_x_idle: 14.0,
                pad_x_active: 16.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                radius: 9.0,
                shadow_alpha: 0.0,
            },
            sidebar: SidebarStyle {
                boxed: false,
                divider: true,
                width: 156.0,
                pad_y: 6.0,
                pad_x: 8.0,
                gap: 4.0,
                item_height: 30.0,
                item_px: 12.0,
                item_radius: 7.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0xf0f2fd).alpha(0.80),
                outer_bg: Color::hex(0xf0f2fd).alpha(0.80),
                box_border: Color::hex(0xd9dcf0),
                active_bg: Color::hex(0xdc55a0),
                active_fg: Color::hex(0xffffff),
                hover_bg: Color::hex(0xe6e8fa),
                text: Color::hex(0x262946),
                muted_text: Color::hex(0x8589a6),
            },
            grid: GridStyle {
                area_pad_x: 16.0,
                area_pad_y: 14.0,
                row_gap: 8.0,
                col_gap: 10.0,
                fixed_width: Some(130.0),
                button_height: 30.0,
                button_px: 9.0,
                button_gap: 7.0,
                button_radius: 7.0,
                bg: t.surface,
                border: Color::hex(0xd9dcf0),
                text: t.foreground,
                hover_bg: Color::hex(0xeef0fe),
                hover_border: t.accent,
                font_size: 12.0,
                icon_physical: Some(16.0),
            },
            footer: FooterStyle {
                height: 40.0,
                pad_x: 12.0,
                gap: 10.0,
                percent_width: 48.0,
                percent_size: 12.0,
                percent_color: Color::hex(0x72769a),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 7.0,
                button_bg: Color::hex(0xf2f4fe),
                button_border: Color::hex(0xd7daf0),
                button_text: Color::hex(0x262946),
                button_hover_bg: Color::hex(0xeaedfd),
                button_hover_border: Color::hex(0xdc55a0),
                button_disabled_bg: Color::hex(0xf1f3fe),
                button_disabled_border: Color::hex(0xdfe2f3),
                button_disabled_text: Color::hex(0xa3a7c1),
            },
            statusbar: StatusbarStyle {
                height: 28.0,
                pad_x: 12.0,
                gap: 10.0,
                top_line: Some(Color::hex(0xcfd4ef).alpha(0.85)),
                bg: Color::hex(0xeef0fc).alpha(0.66),
                fg: Color::hex(0x262946),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0x62678c),
                icon_active_color: Color::hex(0xb23f96),
                icon_active_bg: Color::hex(0xecd6ef),
                icon_active_border: Some(Color::hex(0xd47cc4)),
                icon_hover_bg: Color::hex(0xe6e9fa),
                icon_box: 20.0,
                icon_box_radius: 6.0,
                icon_size: 12.0,
                divider_color: Color::hex(0xd2d6ee),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: Color::hex(0xf7f8ff),
                card_border: Color::hex(0xd9dcf0),
                icon_size: 32.0,
                icon_in_physical_pixels: true,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use cpui::Color;

    #[test]
    fn graffiti_uses_pink_lilac_palette_with_plum_dark_mode() {
        let light = super::theme(false);
        let dark = super::theme(true);
        assert_eq!(light.background, Color::hex(0xe9ecf8));
        assert_eq!(light.accent, Color::hex(0xdc55a0));
        assert_eq!(dark.accent, Color::hex(0xef7fbd));
        assert_eq!(light.surface, Color::hex(0xf2f4fe));
        assert_eq!(dark.surface, Color::hex(0x1c1a2a));
        assert_eq!(dark.background, Color::hex(0x15131f));
        assert_eq!(light.surface.a, 1.0);
        assert_eq!(dark.surface.a, 1.0);
        let light_spec = super::spec(false);
        let dark_spec = super::spec(true);
        // 标题栏与工具栏透明，让整幅涂鸦壁纸透出；标签栏与状态栏以半透明白纱分隔。
        assert_eq!(light_spec.titlebar.bg.a, 0.0);
        assert_eq!(dark_spec.titlebar.bg.a, 0.0);
        assert_eq!(light_spec.toolbar.bg.a, 0.0);
        assert_eq!(dark_spec.toolbar.bg.a, 0.0);
        assert!(light_spec.tabs.bar_bg.a < 1.0);
        assert!(dark_spec.tabs.bar_bg.a < 1.0);
        assert!(light_spec.statusbar.bg.a < 1.0);
        assert!(dark_spec.statusbar.bg.a < 1.0);
        assert_ne!(dark_spec.titlebar.fg, light_spec.titlebar.fg);
        // 深色模式使用墨紫夜色底，不能沿用浅色的粉白底。
        let warm_neutral = |c: Color| c.r > c.b;
        assert!(!warm_neutral(dark.background));
        assert!(!warm_neutral(dark.surface));
        assert!(!warm_neutral(dark_spec.tabs.bar_bg));
        assert!(!warm_neutral(dark_spec.statusbar.bg));
    }
}
