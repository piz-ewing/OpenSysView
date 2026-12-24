use super::tokens::*;
use cpui::{Color, FontWeight, Theme};

// 工装：紧凑、扁平的日常工具风格（原极客主题）。

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        // 工装：暖色工业风，炭灰底 + 琥珀强调色。
        t.background = Color::hex(0x1c1b19);
        t.foreground = Color::hex(0xf2efe9);
        t.surface = Color::hex(0x252320);
        t.muted = Color::hex(0x2c2925);
        t.muted_foreground = Color::hex(0xb3aca0);
        t.border = Color::hex(0x3a3631);
        t.border_strong = Color::hex(0x555047);
        t.accent = Color::hex(0xe0a04b);
        t.accent_hover = Color::hex(0xecb265);
        t.accent_active = Color::hex(0xc98a3b);
        t.accent_foreground = Color::hex(0x1a1206);
        t.secondary = Color::hex(0x35312c);
        t.secondary_foreground = Color::hex(0xf2efe9);
        t.ring = t.accent.alpha(0.30);
        t.selection = t.accent.alpha(0.24);
        t.font_size = 13.0;
        t.font_size_sm = 11.0;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xf2f0ec);
        t.foreground = Color::hex(0x1f1d1a);
        t.surface = Color::hex(0xffffff);
        t.muted = Color::hex(0xf4f2ee);
        t.muted_foreground = Color::hex(0x5f5a52);
        t.border = Color::hex(0xdcd8d0);
        t.border_strong = Color::hex(0xbab3a8);
        t.accent = Color::hex(0xb45309);
        t.accent_hover = Color::hex(0x9a4507);
        t.accent_active = Color::hex(0x7c3706);
        t.accent_foreground = Color::hex(0xffffff);
        t.secondary = Color::hex(0xe9e5dd);
        t.secondary_foreground = Color::hex(0x1f1d1a);
        t.ring = t.accent.alpha(0.26);
        t.selection = t.accent.alpha(0.20);
        t.font_size = 13.0;
        t.font_size_sm = 11.0;
        t
    }
}

fn transparent(t: &Theme) -> Color {
    t.muted.alpha(0.0)
}

fn light_spec(t: Theme) -> ThemeSpec {
    ThemeSpec {
        titlebar: TitleBarStyle {
            height: 36.0,
            pad_left: 12.0,
            close_width: 46.0,
            title_size: 11.0,
            bg: Color::hex(0xfbfaf8),
            fg: Color::hex(0x1f1d1a),
            close_hover_bg: Color::hex(0xc42b1c),
            close_active_bg: Color::hex(0x9e1e14),
            close_icon: Color::hex(0x1f1d1a),
            close_icon_hover: Color::hex(0xffffff),
        },
        toolbar: ToolbarStyle {
            height: 35.0,
            pad_x: 6.0,
            gap: 2.0,
            bg: Color::hex(0xf7f5f1),
            separator_width: 1.0,
            separator_height: 16.0,
            separator_color: t.border,
            separator_gap: 4.0,
            button_width: 26.0,
            button_height: 24.0,
            button_radius: 4.0,
            button_hover_bg: Color::hex(0xf1ece4),
            button_hover_border: Color::hex(0xddd5c8),
            button_checked_bg: Color::hex(0xfbe7cf),
            button_checked_border: Color::hex(0xd99a4e),
            icon_physical: 16.0,
        },
        tabs: TabsStyle {
            bar_bg: Color::hex(0xf2f0ec),
            bar_height: 31.0,
            bar_pad_x: 6.0,
            gap: 2.0,
            idle_bg: Color::hex(0xeceae5),
            idle_border: Color::hex(0xbab3a8),
            idle_text: Color::hex(0x3a352e),
            hover_bg: Color::hex(0xf4f2ee),
            hover_border: Color::hex(0xbab3a8),
            active_bg: Color::hex(0xffffff),
            active_border: Color::hex(0xaaa397),
            active_text: Color::hex(0x191714),
            idle_height: 24.0,
            active_height: 27.0,
            pad_x_idle: 12.0,
            pad_x_active: 12.0,
            font_size: 11.0,
            active_weight: FontWeight::SEMIBOLD,
            radius: 4.0,
            shadow_alpha: 0.10,
        },
        sidebar: SidebarStyle {
            boxed: false,
            divider: true,
            width: 176.0,
            pad_y: 8.0,
            pad_x: 8.0,
            gap: 2.0,
            item_height: 30.0,
            item_px: 10.0,
            item_radius: 6.0,
            font_size: 13.0,
            active_weight: FontWeight::SEMIBOLD,
            bg: Color::hex(0xf4f2ee),
            outer_bg: Color::hex(0xf4f2ee),
            box_border: Color::hex(0x000000),
            active_bg: Color::hex(0xfbe7cf),
            active_fg: Color::hex(0x9a4507),
            hover_bg: Color::hex(0xece8e0),
            text: t.foreground,
            muted_text: Color::hex(0x9a9388),
        },
        grid: GridStyle {
            area_pad_x: 10.0,
            area_pad_y: 10.0,
            row_gap: 10.0,
            col_gap: 10.0,
            fixed_width: None,
            button_height: 28.0,
            button_px: 6.0,
            button_gap: 5.0,
            button_radius: 2.0,
            bg: t.surface,
            border: t.border_strong.mix(t.surface, 0.45),
            text: t.foreground,
            hover_bg: t.muted,
            hover_border: t.accent,
            font_size: 11.0,
            icon_physical: None,
        },
        footer: FooterStyle {
            height: 34.0,
            pad_x: 8.0,
            gap: 8.0,
            percent_width: 48.0,
            percent_size: 11.0,
            percent_color: t.foreground,
            boxed_buttons: false,
            button_height: 24.0,
            button_pad_x: 8.0,
            button_radius: 6.0,
            button_bg: t.secondary,
            button_border: transparent(&t),
            button_text: t.secondary_foreground,
            button_hover_bg: t.secondary.mix(t.secondary_foreground, 0.05),
            button_hover_border: transparent(&t),
            button_disabled_bg: t.secondary,
            button_disabled_border: transparent(&t),
            button_disabled_text: t.secondary_foreground,
        },
        statusbar: StatusbarStyle {
            height: 30.0,
            pad_x: 8.0,
            gap: 2.0,
            top_line: None,
            bg: Color::hex(0xf2f0ec),
            fg: t.foreground,
            summary_size: 11.0,
            icon_gap: 2.0,
            icon_color: t.foreground,
            icon_active_color: t.accent,
            icon_active_bg: Color::hex(0xfbe7cf),
            icon_active_border: Some(Color::hex(0xb45309)),
            icon_hover_bg: Color::hex(0xebe7df),
            icon_box: 24.0,
            icon_box_radius: 6.0,
            icon_size: 13.0,
            divider_color: transparent(&t),
            divider_height: 1.0,
        },
        properties: PropertiesStyle {
            card_bg: Color::hex(0xfaf9f6),
            card_border: Color::hex(0xd6d0c5),
            icon_size: 48.0,
            icon_in_physical_pixels: false,
        },
    }
}

pub fn spec(dark: bool) -> ThemeSpec {
    let t = theme(dark);
    let base = light_spec(t);
    if !dark {
        return base;
    }
    ThemeSpec {
        titlebar: TitleBarStyle {
            bg: t.surface,
            fg: t.foreground,
            close_icon: t.foreground,
            ..base.titlebar
        },
        toolbar: ToolbarStyle {
            bg: t.background,
            button_hover_bg: t.muted,
            button_hover_border: t.border_strong,
            button_checked_bg: Color::hex(0x3d2f1c),
            button_checked_border: t.accent,
            ..base.toolbar
        },
        tabs: TabsStyle {
            bar_bg: t.background,
            idle_bg: Color::hex(0x2b2925),
            idle_border: Color::hex(0x47423b),
            idle_text: Color::hex(0xc9c2b6),
            hover_bg: Color::hex(0x34312c),
            hover_border: Color::hex(0x47423b),
            active_bg: Color::hex(0x24221f),
            active_border: Color::hex(0x5c554a),
            active_text: t.foreground,
            ..base.tabs
        },
        sidebar: SidebarStyle {
            bg: Color::hex(0x252320),
            outer_bg: Color::hex(0x252320),
            active_bg: Color::hex(0x3d2f1c),
            active_fg: Color::hex(0xe7b775),
            hover_bg: Color::hex(0x302d28),
            muted_text: Color::hex(0x8d8578),
            ..base.sidebar
        },
        grid: base.grid,
        footer: base.footer,
        statusbar: StatusbarStyle {
            bg: t.muted,
            icon_active_bg: Color::hex(0x3d2f1c),
            icon_active_border: Some(t.accent),
            icon_hover_bg: Color::hex(0x302d28),
            ..base.statusbar
        },
        properties: PropertiesStyle {
            card_bg: Color::hex(0x252320),
            card_border: Color::hex(0x4d463c),
            ..base.properties
        },
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dark_titlebar_uses_dark_surface() {
        let light = super::spec(false);
        let dark = super::spec(true);
        let theme = super::theme(true);
        assert_eq!(dark.titlebar.bg, theme.surface);
        assert_eq!(dark.titlebar.fg, theme.foreground);
        assert_ne!(dark.titlebar.bg, light.titlebar.bg);
    }
}
