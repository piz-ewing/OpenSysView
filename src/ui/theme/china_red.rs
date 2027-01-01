use super::tokens::*;
use super::{
    ButtonOrnamentSpec, ButtonPalette, MenuBarColors, PageTabColors, PresetVisuals, TableColors,
    TitleBarControlColors, ToolbarPulseColors,
};
use cpui::{Color, FontWeight, Theme};

/// 中国红主题的全部视觉能力与配色表，由主题数据表按预设路由，不在调用点判断预设名。
pub(super) const VISUALS: PresetVisuals = PresetVisuals {
    titlebar_emblem: Some("icons/theme/china_red/cloud_title.png"),
    titlebar_pattern: Some("icons/theme/china_red/title_pattern.png"),
    menu_bar: Some((
        MenuBarColors {
            bg: Color::hex(0xa92a2f),
            fg: Color::hex(0xfff1d8),
            hover_bg: Color::hex(0xbb3a3d),
            border: Color::hex(0xd8a84d),
        },
        MenuBarColors {
            bg: Color::hex(0x2b1318),
            fg: Color::hex(0xf7e3ce),
            hover_bg: Color::hex(0x4a1821),
            border: Color::hex(0xb98a3e),
        },
    )),
    table: Some((
        TableColors {
            header_bg: Color::hex(0x8d1a1f),
            header_fg: Color::hex(0xfff2dc),
            header_divider: Color::hex(0xd8a84d),
            selected_fg: Color::hex(0x2b1a17),
            selected_opacity: 0.65,
            hover_bg: Color::hex(0xc41a2c).alpha(0.16),
        },
        TableColors {
            header_bg: Color::hex(0x3d1219),
            header_fg: Color::hex(0xf7e3ce),
            header_divider: Color::hex(0xb98a3e),
            selected_fg: Color::hex(0xf6ece4),
            selected_opacity: 0.42,
            hover_bg: Color::hex(0xd3213a).alpha(0.28),
        },
    )),
    toolbar_icons: Some((
        (Color::hex(0xffe9c9), Color::hex(0xffd67a)),
        (Color::hex(0xf7e3ce), Color::hex(0xe8c574)),
    )),
    toolbar_pulse: Some((
        ToolbarPulseColors {
            icon: Color::hex(0xffffff),
            background: Color::hex(0xffe08a).alpha(0.42),
            border: Color::hex(0xfff2c2),
        },
        ToolbarPulseColors {
            icon: Color::hex(0xfff8e7),
            background: Color::hex(0xf0c96b).alpha(0.38),
            border: Color::hex(0xffe08a),
        },
    )),
    titlebar_controls: Some((
        TitleBarControlColors {
            bg: Color::hex(0xa02324),
            border: Color::hex(0xe9c57d),
            hover_bg: Color::hex(0xb52c2c),
            active_bg: Color::hex(0x7c1519),
            icon: Color::hex(0xffe4d0),
        },
        TitleBarControlColors {
            bg: Color::hex(0x3a151b),
            border: Color::hex(0xc99b4a),
            hover_bg: Color::hex(0x5e1622),
            active_bg: Color::hex(0x241014),
            icon: Color::hex(0xf2d9bd),
        },
    )),
    sidebar_active_border: Some((Color::hex(0xe9c57d), Color::hex(0xc99b4a))),
    tabs_bar_lines: Some((
        (Color::hex(0xd8a84d), Color::hex(0xe8cf96)),
        (Color::hex(0xc99b4a), Color::hex(0x8a6a34)),
    )),
    tabs_active_gradient: None,
    page_tabs: Some((
        PageTabColors {
            active: Color::hex(0x5a4434),
            inactive: Color::hex(0x7a6a5c),
            muted: Color::hex(0xa8998a),
            underline: Color::hex(0xb09a66),
        },
        PageTabColors {
            active: Color::hex(0xf7e3ce),
            inactive: Color::hex(0xc9b3a8),
            muted: Color::hex(0x8f7a70),
            underline: Color::hex(0xd0ad6a),
        },
    )),
    statusbar_art: Some((
        ("icons/theme/china_red/cloud_status.png", 6.75),
        ("icons/theme/china_red/cloud_status.png", 6.75),
    )),
    button_ornament: Some(ButtonOrnamentSpec {
        sides: [
            "icons/theme/china_red/button_side_left.png",
            "icons/theme/china_red/button_side_right.png",
        ],
        side_width: 8.0,
        light: ButtonPalette {
            background: Color::hex(0xa02324),
            hover: Color::hex(0xb52c2c),
            active: Color::hex(0x7c1519),
            border: Color::hex(0xe9c57d),
            text: Color::hex(0xfff4e2),
        },
        dark: ButtonPalette {
            background: Color::hex(0x4a1820),
            hover: Color::hex(0x5e1d24),
            active: Color::hex(0x321014),
            border: Color::hex(0xc99b4a),
            text: Color::hex(0xf7e3ce),
        },
    }),
    button_decor: Some(super::china_red_art::button_side_filigree),
    page_background: Some(super::china_red_art::page_background),
    page_surface_alpha: None,
    main_tabs_decor: Some(super::china_red_art::tabs_lantern),
    idle_tab_decor: Some(super::china_red_art::tab_gilt_idle),
};

// 中国红：朱红强调、暖白宣纸底与乌木深底，配以少量鎏金细线，独立于其他预设。

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        t.background = Color::hex(0x171011);
        t.foreground = Color::hex(0xf6ece4);
        t.surface = Color::hex(0x221618);
        t.muted = Color::hex(0x3a2024);
        t.muted_foreground = Color::hex(0xc4aaa2);
        t.border = Color::hex(0x3b2426);
        t.border_strong = Color::hex(0x5b3639);
        t.accent = Color::hex(0xd3213a);
        t.accent_hover = Color::hex(0xe63b52);
        t.accent_active = Color::hex(0xb2172e);
        t.accent_foreground = Color::hex(0xfff8f2);
        t.secondary = Color::hex(0x342023);
        t.secondary_foreground = Color::hex(0xf6ece4);
        t.danger = Color::hex(0xff6b6b);
        t.success = Color::hex(0x7ecf9c);
        t.warning = Color::hex(0xe0b25c);
        t.ring = t.accent.alpha(0.38);
        t.selection = t.accent.alpha(0.42);
        t.disabled_opacity = 0.64;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xf8f2e8);
        t.foreground = Color::hex(0x2b1a17);
        t.surface = Color::hex(0xfdfaf3);
        t.muted = Color::hex(0xf1dfd1);
        t.muted_foreground = Color::hex(0x7c5c52);
        t.border = Color::hex(0xead9ca);
        t.border_strong = Color::hex(0xc9ab9a);
        t.accent = Color::hex(0xc8102e);
        t.accent_hover = Color::hex(0xdc1f3b);
        t.accent_active = Color::hex(0xa60c24);
        t.accent_foreground = Color::hex(0xffffff);
        t.secondary = Color::hex(0xf3e4d8);
        t.secondary_foreground = Color::hex(0x3a1814);
        t.danger = Color::hex(0xb91c1c);
        t.success = Color::hex(0x2f6b3f);
        t.warning = Color::hex(0xb3741a);
        t.ring = t.accent.alpha(0.26);
        t.selection = t.accent.alpha(0.30);
        t.disabled_opacity = 0.68;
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
                bg: Color::hex(0x2b1318),
                fg: Color::hex(0xf9ece3),
                close_hover_bg: Color::hex(0xc8102e),
                close_active_bg: Color::hex(0x9e0c24),
                close_icon: Color::hex(0xe7c9c2),
                close_icon_hover: Color::hex(0xffffff),
            },
            toolbar: ToolbarStyle {
                height: 34.0,
                pad_x: 8.0,
                gap: 2.0,
                bg: Color::hex(0x32141a),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: Color::hex(0xb98a3e),
                separator_gap: 6.0,
                button_width: 28.0,
                button_height: 26.0,
                button_radius: 4.0,
                button_hover_bg: Color::hex(0x4a1821),
                button_hover_border: Color::hex(0xc99b4a),
                button_checked_bg: Color::hex(0x5e1520),
                button_checked_border: Color::hex(0xe2b25a),
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0x241013),
                bar_height: 34.0,
                bar_pad_x: 8.0,
                gap: 4.0,
                idle_bg: Color::hex(0x35181d),
                idle_border: Color::hex(0x8a6a34),
                idle_text: Color::hex(0xe0bea0),
                hover_bg: Color::hex(0x4a1821),
                hover_border: Color::hex(0xc99b4a),
                active_bg: Color::hex(0xb5162d),
                active_border: Color::hex(0xe2b25a),
                active_text: Color::hex(0xfff8f3),
                idle_height: 26.0,
                active_height: 28.0,
                pad_x_idle: 12.0,
                pad_x_active: 13.0,
                font_size: 12.0,
                active_weight: FontWeight::MEDIUM,
                radius: 5.0,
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
                font_size: 13.0,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0x221517),
                outer_bg: Color::hex(0x221517),
                box_border: Color::hex(0x000000),
                active_bg: Color::hex(0x5a1420),
                active_fg: Color::hex(0xfff3eb),
                hover_bg: Color::hex(0x4a2329),
                text: Color::hex(0xf6ece4),
                muted_text: Color::hex(0xa17f77),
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
                button_radius: 5.0,
                bg: t.surface,
                border: Color::hex(0x44292c),
                text: t.foreground,
                hover_bg: Color::hex(0x321c1f),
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
                percent_color: Color::hex(0xd3b2a9),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 5.0,
                button_bg: t.secondary,
                button_border: t.border_strong,
                button_text: t.foreground,
                button_hover_bg: t.muted,
                button_hover_border: Color::hex(0x7a4a50),
                button_disabled_bg: t.muted,
                button_disabled_border: t.border,
                button_disabled_text: t.muted_foreground,
            },
            statusbar: StatusbarStyle {
                height: 26.0,
                pad_x: 10.0,
                gap: 10.0,
                top_line: Some(Color::hex(0xb98a3e)),
                bg: Color::hex(0x2b1318),
                fg: Color::hex(0xf1d9be),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0xf2d9bd),
                icon_active_color: Color::hex(0xe8c574),
                icon_active_bg: Color::hex(0x5e1520),
                icon_active_border: Some(Color::hex(0xc99b4a)),
                icon_hover_bg: Color::hex(0x4a1821),
                icon_box: 20.0,
                icon_box_radius: 4.0,
                icon_size: 12.0,
                divider_color: Color::hex(0x7a4a50),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: t.secondary,
                card_border: t.border_strong,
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
                bg: Color::hex(0x8c1b1f),
                fg: Color::hex(0xfff4e4),
                close_hover_bg: Color::hex(0x6b0816),
                close_active_bg: Color::hex(0x4d0610),
                close_icon: Color::hex(0xffe9c9),
                close_icon_hover: Color::hex(0xffffff),
            },
            toolbar: ToolbarStyle {
                height: 34.0,
                pad_x: 8.0,
                gap: 2.0,
                bg: Color::hex(0xa8292d),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: Color::hex(0xd9b15a),
                separator_gap: 6.0,
                button_width: 28.0,
                button_height: 26.0,
                button_radius: 4.0,
                button_hover_bg: Color::hex(0xb9383b),
                button_hover_border: Color::hex(0xe7c56f),
                button_checked_bg: Color::hex(0x7c151a),
                button_checked_border: Color::hex(0xe7c56f),
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0xf7f1e1),
                bar_height: 34.0,
                bar_pad_x: 8.0,
                gap: 4.0,
                idle_bg: Color::hex(0x9b1e22),
                idle_border: Color::hex(0xd2a355),
                idle_text: Color::hex(0xffeccb),
                hover_bg: Color::hex(0xad2629),
                hover_border: Color::hex(0xe4bd6c),
                active_bg: Color::hex(0xbe2428),
                active_border: Color::hex(0xe6be68),
                active_text: Color::hex(0xfffaf0),
                idle_height: 26.0,
                active_height: 28.0,
                pad_x_idle: 12.0,
                pad_x_active: 13.0,
                font_size: 12.0,
                active_weight: FontWeight::MEDIUM,
                radius: 5.0,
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
                font_size: 13.0,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0xf5eae0),
                outer_bg: Color::hex(0xf5eae0),
                box_border: Color::hex(0x000000),
                active_bg: Color::hex(0xb7242a),
                active_fg: Color::hex(0xfff7ec),
                hover_bg: Color::hex(0xe8cfbc),
                text: Color::hex(0x33201b),
                muted_text: Color::hex(0xa4867b),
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
                button_radius: 5.0,
                bg: t.surface,
                border: Color::hex(0xe0c9bb),
                text: t.foreground,
                hover_bg: Color::hex(0xf9efe7),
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
                percent_color: Color::hex(0x6d5248),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 5.0,
                button_bg: Color::hex(0xfffaf5),
                button_border: Color::hex(0xd9bfb0),
                button_text: Color::hex(0x2a1a17),
                button_hover_bg: Color::hex(0xf9ece1),
                button_hover_border: Color::hex(0xc9a894),
                button_disabled_bg: Color::hex(0xfbf5ef),
                button_disabled_border: Color::hex(0xe7d5c7),
                button_disabled_text: Color::hex(0xb39c90),
            },
            statusbar: StatusbarStyle {
                height: 26.0,
                pad_x: 10.0,
                gap: 10.0,
                top_line: Some(Color::hex(0xd8a84d)),
                bg: Color::hex(0x921e1f),
                fg: Color::hex(0xffead0),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0xfff2dd),
                icon_active_color: Color::hex(0xe7c56f),
                icon_active_bg: Color::hex(0x6b0816),
                icon_active_border: Some(Color::hex(0xe7c56f)),
                icon_hover_bg: Color::hex(0xa92729),
                icon_box: 20.0,
                icon_box_radius: 4.0,
                icon_size: 12.0,
                divider_color: Color::hex(0xc18b3d),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: Color::hex(0xfff8f2),
                card_border: Color::hex(0xe3cdbf),
                icon_size: 32.0,
                icon_in_physical_pixels: true,
            },
        }
    }
}
