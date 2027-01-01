use super::tokens::*;
use super::{MenuBarColors, PageTabColors, PresetVisuals, TableColors, ToolbarPulseColors};
use cpui::{Color, FontWeight, Theme};

/// 元旦主题的全部视觉能力与配色表，由主题数据表按预设路由，不在调用点判断预设名。
pub(super) const VISUALS: PresetVisuals = PresetVisuals {
    titlebar_emblem: Some("icons/theme/new_year/title_cloud.png"),
    titlebar_pattern: None,
    menu_bar: Some((
        MenuBarColors {
            bg: Color::hex(0xf9f3e5).alpha(0.0),
            fg: Color::hex(0x3a3128),
            hover_bg: Color::hex(0xefe3cc),
            border: Color::hex(0xddceb4),
        },
        MenuBarColors {
            bg: Color::hex(0x14171d).alpha(0.0),
            fg: Color::hex(0xe4e2db),
            hover_bg: Color::hex(0x252c38),
            border: Color::hex(0x303a49),
        },
    )),
    table: Some((
        TableColors {
            header_bg: Color::hex(0xf2ecde),
            header_fg: Color::hex(0x44392d),
            header_divider: Color::hex(0xdccaa9),
            selected_fg: Color::hex(0x382a18),
            selected_opacity: 0.5,
            hover_bg: Color::hex(0xc89342).alpha(0.14),
        },
        TableColors {
            header_bg: Color::hex(0x202632),
            header_fg: Color::hex(0xe6e2d8),
            header_divider: Color::hex(0x3a4557),
            selected_fg: Color::hex(0xfff7e6),
            selected_opacity: 0.42,
            hover_bg: Color::hex(0xd9a557).alpha(0.24),
        },
    )),
    toolbar_icons: Some((
        (Color::hex(0x9a7846), Color::hex(0x7a5724)),
        (Color::hex(0xdcbf8b), Color::hex(0xf4d28f)),
    )),
    toolbar_pulse: Some((
        ToolbarPulseColors {
            icon: Color::hex(0xffffff),
            background: Color::hex(0xe8be72).alpha(0.5),
            border: Color::hex(0xf4d592),
        },
        ToolbarPulseColors {
            icon: Color::hex(0xfff8e7),
            background: Color::hex(0xd9a557).alpha(0.38),
            border: Color::hex(0xebc57a),
        },
    )),
    titlebar_controls: None,
    sidebar_active_border: Some((Color::hex(0xf2ddb2), Color::hex(0xe6bc72))),
    tabs_bar_lines: Some((
        (Color::hex(0xe9dec9), Color::hex(0xd8c7a8)),
        (Color::hex(0x3a4557), Color::hex(0x2a323f)),
    )),
    tabs_active_gradient: Some((
        (
            Color::hex(0xf0c88b),
            Color::hex(0xf3d49e),
            Color::hex(0xf7dfb4),
        ),
        (
            Color::hex(0xe0ae5e),
            Color::hex(0xd19b4a),
            Color::hex(0xbc8638),
        ),
    )),
    page_tabs: Some((
        PageTabColors {
            active: Color::hex(0x6b4a1e),
            inactive: Color::hex(0x7f6d58),
            muted: Color::hex(0xa79883),
            underline: Color::hex(0xc89342),
        },
        PageTabColors {
            active: Color::hex(0xf2ce86),
            inactive: Color::hex(0xb9bdc7),
            muted: Color::hex(0x7f8794),
            underline: Color::hex(0xd9a557),
        },
    )),
    statusbar_art: Some((
        ("icons/theme/new_year/cloud_right.png", 420.0 / 130.0),
        ("icons/theme/new_year/cloud_right_dark.png", 420.0 / 130.0),
    )),
    button_ornament: None,
    button_decor: None,
    page_background: Some(super::new_year_art::page_background),
    page_surface_alpha: None,
    main_tabs_decor: None,
    idle_tab_decor: None,
};

// 元旦：暖米白宣纸底、鎏金晨光强调与深栗文字，配浅绛水墨山形、梅花枝与日出插画；
// 深色模式为夜蓝灰底配暖金强调。

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        t.background = Color::hex(0x14171d);
        t.foreground = Color::hex(0xe8e6e0);
        t.surface = Color::hex(0x1a1e26);
        t.muted = Color::hex(0x232833);
        t.muted_foreground = Color::hex(0x9aa3b2);
        t.border = Color::hex(0x303847);
        t.border_strong = Color::hex(0x4a5568);
        t.accent = Color::hex(0xd9a557);
        t.accent_hover = Color::hex(0xe8b96c);
        t.accent_active = Color::hex(0xbe8a3e);
        t.accent_foreground = Color::hex(0x1b1509);
        t.secondary = Color::hex(0x242a35);
        t.secondary_foreground = Color::hex(0xe8e6e0);
        t.danger = Color::hex(0xf07167);
        t.success = Color::hex(0x6fcf97);
        t.warning = Color::hex(0xe5b567);
        t.ring = t.accent.alpha(0.36);
        t.selection = t.accent.alpha(0.32);
        t.disabled_opacity = 0.62;
        t.control_height_sm = 28.0;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xf9f3e5);
        t.foreground = Color::hex(0x3a3128);
        t.surface = Color::hex(0xf5efe2);
        t.muted = Color::hex(0xf1e8d7);
        t.muted_foreground = Color::hex(0x8b7c67);
        t.border = Color::hex(0xe4d6bd);
        t.border_strong = Color::hex(0xcdb693);
        t.accent = Color::hex(0xc89342);
        t.accent_hover = Color::hex(0xd9a555);
        t.accent_active = Color::hex(0xab7a30);
        t.accent_foreground = Color::hex(0xfffbf1);
        t.secondary = Color::hex(0xf2e7d3);
        t.secondary_foreground = Color::hex(0x3a2d1f);
        t.danger = Color::hex(0xb4432f);
        t.success = Color::hex(0x4f7a45);
        t.warning = Color::hex(0xb07a20);
        t.ring = t.accent.alpha(0.28);
        t.selection = t.accent.alpha(0.24);
        t.disabled_opacity = 0.66;
        t.control_height_sm = 28.0;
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
                height: 34.0,
                pad_left: 12.0,
                close_width: 46.0,
                title_size: 12.5,
                bg: Color::hex(0x14171d).alpha(0.0),
                fg: Color::hex(0xe8e5dd),
                close_hover_bg: Color::hex(0x2a3240),
                close_active_bg: Color::hex(0x202632),
                close_icon: Color::hex(0xb9bdc7),
                close_icon_hover: Color::hex(0xffffff),
            },
            toolbar: ToolbarStyle {
                height: 36.0,
                pad_x: 10.0,
                gap: 2.0,
                bg: Color::hex(0x14171d).alpha(0.0),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: Color::hex(0x3a4557),
                separator_gap: 7.0,
                button_width: 30.0,
                button_height: 28.0,
                button_radius: 5.0,
                button_hover_bg: Color::hex(0x252c38),
                button_hover_border: Color::hex(0x4a5568),
                button_checked_bg: Color::hex(0x3b3120),
                button_checked_border: Color::hex(0xd9a557),
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0x171b22),
                bar_height: 34.0,
                bar_pad_x: 10.0,
                gap: 4.0,
                idle_bg: Color::hex(0x20252e),
                idle_border: Color::hex(0x333c4b),
                idle_text: Color::hex(0xc4c2ba),
                hover_bg: Color::hex(0x262d39),
                hover_border: Color::hex(0x7c6a49),
                active_bg: Color::hex(0xc5903f),
                active_border: Color::hex(0xe2bc77),
                active_text: Color::hex(0x24170a),
                idle_height: 25.0,
                active_height: 28.0,
                pad_x_idle: 14.0,
                pad_x_active: 16.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                radius: 7.0,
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
                item_radius: 6.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0x151920),
                outer_bg: Color::hex(0x151920),
                box_border: Color::hex(0x303847),
                active_bg: Color::hex(0xd9a557),
                active_fg: Color::hex(0x1a1408),
                hover_bg: Color::hex(0x232a35),
                text: Color::hex(0xe2e0d9),
                muted_text: Color::hex(0x8e96a3),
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
                button_radius: 6.0,
                bg: t.surface,
                border: Color::hex(0x303847),
                text: t.foreground,
                hover_bg: Color::hex(0x242b36),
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
                percent_color: Color::hex(0xcbb78f),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 6.0,
                button_bg: Color::hex(0x222834),
                button_border: Color::hex(0x3a4557),
                button_text: Color::hex(0xe6e3db),
                button_hover_bg: Color::hex(0x2b3342),
                button_hover_border: Color::hex(0xd9a557),
                button_disabled_bg: Color::hex(0x1d222b),
                button_disabled_border: Color::hex(0x2b323e),
                button_disabled_text: Color::hex(0x7f8794),
            },
            statusbar: StatusbarStyle {
                height: 30.0,
                pad_x: 12.0,
                gap: 10.0,
                top_line: Some(Color::hex(0x3e4757)),
                bg: Color::hex(0x171b22),
                fg: Color::hex(0xdddad1),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0xc9a463),
                icon_active_color: Color::hex(0xf4d28f),
                icon_active_bg: Color::hex(0x3a2f1c),
                icon_active_border: Some(Color::hex(0xd9a557)),
                icon_hover_bg: Color::hex(0x242b36),
                icon_box: 20.0,
                icon_box_radius: 5.0,
                icon_size: 12.0,
                divider_color: Color::hex(0x3a4557),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: Color::hex(0x1e242e),
                card_border: Color::hex(0x323b4a),
                icon_size: 32.0,
                icon_in_physical_pixels: true,
            },
        }
    } else {
        ThemeSpec {
            titlebar: TitleBarStyle {
                height: 34.0,
                pad_left: 12.0,
                close_width: 46.0,
                title_size: 12.5,
                bg: Color::hex(0xf9f3e5).alpha(0.0),
                fg: Color::hex(0x3a3128),
                close_hover_bg: Color::hex(0xeadfc9),
                close_active_bg: Color::hex(0xdfd0b2),
                close_icon: Color::hex(0x5b4d3b),
                close_icon_hover: Color::hex(0x2e2519),
            },
            toolbar: ToolbarStyle {
                height: 36.0,
                pad_x: 10.0,
                gap: 2.0,
                bg: Color::hex(0xf9f3e5).alpha(0.0),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: Color::hex(0xd9c9ac),
                separator_gap: 7.0,
                button_width: 30.0,
                button_height: 28.0,
                button_radius: 5.0,
                button_hover_bg: Color::hex(0xf0e6d2),
                button_hover_border: Color::hex(0xd9be8c),
                button_checked_bg: Color::hex(0xf1dfbd),
                button_checked_border: Color::hex(0xc89342),
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0xf7f1e4),
                bar_height: 34.0,
                bar_pad_x: 10.0,
                gap: 4.0,
                idle_bg: Color::hex(0xf1e9d9),
                idle_border: Color::hex(0xdccbae),
                idle_text: Color::hex(0x55483a),
                hover_bg: Color::hex(0xf8f2e6),
                hover_border: Color::hex(0xcbb07f),
                active_bg: Color::hex(0xf2cd93),
                active_border: Color::hex(0xd9b47f),
                active_text: Color::hex(0x3a2d1f),
                idle_height: 25.0,
                active_height: 28.0,
                pad_x_idle: 14.0,
                pad_x_active: 16.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                radius: 7.0,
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
                item_radius: 6.0,
                font_size: 12.5,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0xf2eada),
                outer_bg: Color::hex(0xf2eada),
                box_border: Color::hex(0xe4d6bd),
                active_bg: Color::hex(0xc89342),
                active_fg: Color::hex(0xfffbf2),
                hover_bg: Color::hex(0xe9ddc5),
                text: Color::hex(0x44382c),
                muted_text: Color::hex(0x9c8d78),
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
                button_radius: 6.0,
                bg: t.surface,
                border: Color::hex(0xe4d6bd),
                text: t.foreground,
                hover_bg: Color::hex(0xf8f1e3),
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
                percent_color: Color::hex(0x7a6445),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 6.0,
                button_bg: Color::hex(0xfcf7ec),
                button_border: Color::hex(0xddcdb0),
                button_text: Color::hex(0x3d3225),
                button_hover_bg: Color::hex(0xf5ead4),
                button_hover_border: Color::hex(0xc89342),
                button_disabled_bg: Color::hex(0xf7f2e6),
                button_disabled_border: Color::hex(0xe7dbc5),
                button_disabled_text: Color::hex(0xb0a28c),
            },
            statusbar: StatusbarStyle {
                height: 30.0,
                pad_x: 12.0,
                gap: 10.0,
                top_line: Some(Color::hex(0xdfd0b5)),
                bg: Color::hex(0xf7f1e3),
                fg: Color::hex(0x44392c),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0x9a7e52),
                icon_active_color: Color::hex(0x8a5a1e),
                icon_active_bg: Color::hex(0xf0ddb6),
                icon_active_border: Some(Color::hex(0xc89342)),
                icon_hover_bg: Color::hex(0xefe3cb),
                icon_box: 20.0,
                icon_box_radius: 5.0,
                icon_size: 12.0,
                divider_color: Color::hex(0xd9c9ac),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: Color::hex(0xfffaf0),
                card_border: Color::hex(0xe6d7bc),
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
    fn new_year_uses_cream_gold_palette_and_night_dark_mode() {
        let light = super::theme(false);
        let dark = super::theme(true);
        assert_eq!(light.background, Color::hex(0xf9f3e5));
        assert_eq!(light.accent, Color::hex(0xc89342));
        assert_eq!(dark.accent, Color::hex(0xd9a557));
        assert_eq!(light.surface, Color::hex(0xf5efe2));
        assert_eq!(dark.surface, Color::hex(0x1a1e26));
        assert_eq!(dark.background, Color::hex(0x14171d));
        assert_eq!(light.surface.a, 1.0);
        assert_eq!(dark.surface.a, 1.0);
        let light_spec = super::spec(false);
        let dark_spec = super::spec(true);
        // 标题栏、菜单栏和工具栏透明，让底层山形水彩透出；标签栏与状态栏保持实色分隔。
        assert_eq!(light_spec.titlebar.bg.a, 0.0);
        assert_eq!(dark_spec.titlebar.bg.a, 0.0);
        assert_eq!(light_spec.toolbar.bg.a, 0.0);
        assert_eq!(dark_spec.toolbar.bg.a, 0.0);
        assert_eq!(light_spec.tabs.bar_bg, Color::hex(0xf7f1e4));
        assert_eq!(dark_spec.tabs.bar_bg, Color::hex(0x171b22));
        assert_eq!(light_spec.statusbar.bg, Color::hex(0xf7f1e3));
        assert_eq!(dark_spec.statusbar.bg, Color::hex(0x171b22));
        assert_ne!(dark_spec.titlebar.fg, light_spec.titlebar.fg);
        // 深色模式使用夜蓝灰底，不能沿用浅色的暖棕/暖米色系。
        let warm_neutral = |c: Color| c.r > c.b;
        assert!(!warm_neutral(dark.background));
        assert!(!warm_neutral(dark.surface));
        assert!(!warm_neutral(dark_spec.tabs.bar_bg));
        assert!(!warm_neutral(dark_spec.statusbar.bg));
    }
}
