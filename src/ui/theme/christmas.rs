use super::tokens::*;
use cpui::{Color, FontWeight, Theme};

// 圣诞：雪白珍珠底、绯红强调、松绿辅助与烫金细线，独立于其他预设。

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        t.background = Color::hex(0x081421);
        t.foreground = Color::hex(0xe8f1f9);
        t.surface = Color::hex(0x132a42);
        t.muted = Color::hex(0x102338);
        t.muted_foreground = Color::hex(0x8fa8bd);
        t.border = Color::hex(0x27445f);
        t.border_strong = Color::hex(0x3d5c78);
        t.accent = Color::hex(0xd3464c);
        t.accent_hover = Color::hex(0xe6696d);
        t.accent_active = Color::hex(0xb32d34);
        t.accent_foreground = Color::hex(0xfff7f2);
        t.secondary = Color::hex(0x1b3a54);
        t.secondary_foreground = Color::hex(0xeaf3fb);
        t.danger = Color::hex(0xf87171);
        t.success = Color::hex(0x6ee7a8);
        t.warning = Color::hex(0xf0c16a);
        t.ring = t.accent.alpha(0.35);
        t.selection = t.accent.alpha(0.28);
        t.disabled_opacity = 0.64;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xeef4fa);
        t.foreground = Color::hex(0x1e293b);
        t.surface = Color::hex(0xffffff);
        t.muted = Color::hex(0xedf5fb);
        t.muted_foreground = Color::hex(0x758a9d);
        t.border = Color::hex(0xd9e6ef);
        t.border_strong = Color::hex(0xbfd4e3);
        t.accent = Color::hex(0xc9353b);
        t.accent_hover = Color::hex(0xd94b4f);
        t.accent_active = Color::hex(0xa91f28);
        t.accent_foreground = Color::hex(0xffffff);
        t.secondary = Color::hex(0xe8f2f9);
        t.secondary_foreground = Color::hex(0x1d3549);
        t.danger = Color::hex(0xb8262e);
        t.success = Color::hex(0x1d5e43);
        t.warning = Color::hex(0x9c7628);
        t.ring = t.accent.alpha(0.28);
        t.selection = t.accent.alpha(0.20);
        t.disabled_opacity = 0.65;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    }
}

pub fn spec(dark: bool) -> ThemeSpec {
    let t = theme(dark);
    let accent_soft = t.accent.alpha(if dark { 0.22 } else { 0.12 });
    if dark {
        ThemeSpec {
            titlebar: TitleBarStyle {
                height: 32.0,
                pad_left: 10.0,
                close_width: 44.0,
                title_size: 12.0,
                bg: Color::hex(0x0b1a2b).alpha(0.88),
                fg: Color::hex(0xeaf3fb),
                close_hover_bg: Color::hex(0xc9353b),
                close_active_bg: Color::hex(0xa91f28),
                close_icon: Color::hex(0x9fb9cd),
                close_icon_hover: Color::hex(0xffffff),
            },
            toolbar: ToolbarStyle {
                height: 34.0,
                pad_x: 8.0,
                gap: 2.0,
                bg: Color::hex(0x0f2237).alpha(0.84),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: t.border,
                separator_gap: 6.0,
                button_width: 28.0,
                button_height: 26.0,
                button_radius: 6.0,
                button_hover_bg: Color::hex(0x17324a),
                button_hover_border: Color::hex(0xd4af5f),
                button_checked_bg: accent_soft,
                button_checked_border: t.accent,
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0x0a192b).alpha(0.80),
                bar_height: 33.0,
                bar_pad_x: 8.0,
                gap: 3.0,
                idle_bg: Color::hex(0x132a42),
                idle_border: Color::hex(0x27445f),
                idle_text: Color::hex(0x9eb6ca),
                hover_bg: Color::hex(0x1a3550),
                hover_border: Color::hex(0x476784),
                active_bg: Color::hex(0xc9353b),
                active_border: Color::hex(0xd4af5f),
                active_text: Color::hex(0xffffff),
                idle_height: 26.0,
                active_height: 28.0,
                pad_x_idle: 12.0,
                pad_x_active: 13.0,
                font_size: 12.0,
                active_weight: FontWeight::MEDIUM,
                radius: 8.0,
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
                item_radius: 8.0,
                font_size: 13.0,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0x0d1f33).alpha(0.84),
                outer_bg: Color::hex(0x0d1f33).alpha(0.84),
                box_border: Color::hex(0x081421),
                active_bg: Color::hex(0xc9353b),
                active_fg: Color::hex(0xffffff),
                hover_bg: Color::hex(0x17324a),
                text: Color::hex(0xdbe9f4),
                muted_text: Color::hex(0x8fa8bd),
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
                border: Color::hex(0x27445f),
                text: t.foreground,
                hover_bg: Color::hex(0x1a3550),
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
                percent_color: Color::hex(0x8fa8bd),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 6.0,
                button_bg: t.secondary,
                button_border: Color::hex(0x2e4f6b),
                button_text: t.secondary_foreground,
                button_hover_bg: Color::hex(0x234560),
                button_hover_border: Color::hex(0xd4af5f),
                button_disabled_bg: t.surface,
                button_disabled_border: t.border,
                button_disabled_text: t.muted_foreground,
            },
            statusbar: StatusbarStyle {
                height: 26.0,
                pad_x: 10.0,
                gap: 10.0,
                top_line: Some(Color::hex(0xd4af5f).alpha(0.65)),
                bg: Color::hex(0x081421),
                fg: Color::hex(0xcfe0ee),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0x9fb9cd),
                icon_active_color: Color::hex(0xffffff),
                icon_active_bg: Color::hex(0xc9353b),
                icon_active_border: None,
                icon_hover_bg: Color::hex(0x17324a),
                icon_box: 18.0,
                icon_box_radius: 4.0,
                icon_size: 12.0,
                divider_color: Color::hex(0x27445f),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: Color::hex(0x10243a),
                card_border: Color::hex(0x27445f),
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
                bg: Color::hex(0xf7fbfe).alpha(0.88),
                fg: Color::hex(0x1d3549),
                close_hover_bg: Color::hex(0xc9353b),
                close_active_bg: Color::hex(0xa91f28),
                close_icon: Color::hex(0x3d5b72),
                close_icon_hover: Color::hex(0xffffff),
            },
            toolbar: ToolbarStyle {
                height: 34.0,
                pad_x: 8.0,
                gap: 2.0,
                bg: Color::hex(0xffffff).alpha(0.84),
                separator_width: 1.0,
                separator_height: 18.0,
                separator_color: t.border,
                separator_gap: 6.0,
                button_width: 28.0,
                button_height: 26.0,
                button_radius: 6.0,
                button_hover_bg: Color::hex(0xf1f8fc),
                button_hover_border: Color::hex(0xd4af5f),
                button_checked_bg: accent_soft,
                button_checked_border: t.accent,
                icon_physical: 18.0,
            },
            tabs: TabsStyle {
                bar_bg: Color::hex(0xedf5fb).alpha(0.80),
                bar_height: 33.0,
                bar_pad_x: 8.0,
                gap: 3.0,
                idle_bg: Color::hex(0xf8fcfe),
                idle_border: Color::hex(0xd7e5f0),
                idle_text: Color::hex(0x4d6578),
                hover_bg: Color::hex(0xffffff),
                hover_border: Color::hex(0xbcd4e4),
                active_bg: Color::hex(0xc9353b),
                active_border: Color::hex(0xa91f28),
                active_text: Color::hex(0xffffff),
                idle_height: 26.0,
                active_height: 28.0,
                pad_x_idle: 12.0,
                pad_x_active: 13.0,
                font_size: 12.0,
                active_weight: FontWeight::MEDIUM,
                radius: 8.0,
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
                item_radius: 8.0,
                font_size: 13.0,
                active_weight: FontWeight::MEDIUM,
                bg: Color::hex(0xf1f8fd).alpha(0.84),
                outer_bg: Color::hex(0xf1f8fd).alpha(0.84),
                box_border: Color::hex(0xd7e5f0),
                active_bg: Color::hex(0xc9353b),
                active_fg: Color::hex(0xffffff),
                hover_bg: Color::hex(0xe2eff8),
                text: Color::hex(0x2b4a60),
                muted_text: Color::hex(0x7c95a9),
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
                border: Color::hex(0xd9e6ef),
                text: t.foreground,
                hover_bg: Color::hex(0xf0f7fc),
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
                percent_color: Color::hex(0x758a9d),
                boxed_buttons: true,
                button_height: 26.0,
                button_pad_x: 10.0,
                button_radius: 6.0,
                button_bg: Color::hex(0xeef6fb),
                button_border: Color::hex(0xcfe0ec),
                button_text: Color::hex(0x1d3549),
                button_hover_bg: Color::hex(0xe3f0f9),
                button_hover_border: Color::hex(0xb7d1e3),
                button_disabled_bg: Color::hex(0xf4f9fd),
                button_disabled_border: Color::hex(0xd9e6ef),
                button_disabled_text: Color::hex(0x93a7b7),
            },
            statusbar: StatusbarStyle {
                height: 26.0,
                pad_x: 10.0,
                gap: 10.0,
                top_line: Some(Color::hex(0xc9a45c).alpha(0.65)),
                bg: Color::hex(0xedf6f2),
                fg: Color::hex(0x2b4c3d),
                summary_size: 11.5,
                icon_gap: 2.0,
                icon_color: Color::hex(0x1c4532),
                icon_active_color: Color::hex(0xffffff),
                icon_active_bg: Color::hex(0xc9353b),
                icon_active_border: None,
                icon_hover_bg: Color::hex(0xdfeee7),
                icon_box: 18.0,
                icon_box_radius: 4.0,
                icon_size: 12.0,
                divider_color: Color::hex(0xbdd6ca),
                divider_height: 13.0,
            },
            properties: PropertiesStyle {
                card_bg: Color::hex(0xffffff),
                card_border: Color::hex(0xc9dce8),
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
    fn christmas_uses_white_pearl_crimson_gold_palette_without_light_leaks() {
        let light = super::theme(false);
        let dark = super::theme(true);
        assert_eq!(light.accent, Color::hex(0xc9353b));
        assert_eq!(dark.accent, Color::hex(0xd3464c));
        assert_eq!(light.foreground, Color::hex(0x1e293b));
        assert_eq!(light.surface.a, 1.0);
        assert_eq!(dark.surface.a, 1.0);
        let light_spec = super::spec(false);
        let dark_spec = super::spec(true);
        assert_eq!(light_spec.titlebar.fg, Color::hex(0x1d3549));
        assert_eq!(light_spec.statusbar.bg, Color::hex(0xedf6f2));
        assert_eq!(light_spec.sidebar.active_bg, Color::hex(0xc9353b));
        assert_eq!(dark_spec.titlebar.fg, Color::hex(0xeaf3fb));
        assert_eq!(dark_spec.sidebar.active_bg, Color::hex(0xc9353b));
        assert!(light_spec.titlebar.bg.a < 1.0 && dark_spec.titlebar.bg.a < 1.0);
        assert_ne!(dark_spec.titlebar.bg, light_spec.titlebar.bg);
        assert_ne!(dark_spec.tabs.bar_bg, light_spec.tabs.bar_bg);
        assert_ne!(dark_spec.sidebar.bg, light_spec.sidebar.bg);
        assert_ne!(dark_spec.toolbar.bg, light_spec.toolbar.bg);
        assert_ne!(dark_spec.statusbar.bg, light_spec.statusbar.bg);
    }
}
