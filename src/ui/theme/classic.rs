use super::tokens::*;
use cpui::{Color, FontWeight, Theme};

// 主题相互独立：只共享 tokens.rs 中的类型，不调用其他预设的 theme/spec，
// 避免某一主题的几何参数或浅色默认值通过继承泄漏到另一主题的深色模式。

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        t.accent = Color::hex(0x4da3ff);
        t.font_size = 13.0;
        t.font_size_sm = 11.0;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xf0f0f0);
        t.accent = Color::hex(0x0078d4);
        t.ring = Color::hex(0x0078d4).alpha(0.28);
        t.selection = Color::hex(0x0078d4).alpha(0.22);
        t.font_size = 13.0;
        t.font_size_sm = 11.0;
        t
    }
}

fn transparent(t: &Theme) -> Color {
    t.muted.alpha(0.0)
}

fn base_spec(t: Theme) -> ThemeSpec {
    ThemeSpec {
        titlebar: TitleBarStyle {
            height: 36.0,
            pad_left: 12.0,
            close_width: 46.0,
            title_size: 11.0,
            bg: Color::hex(0xffffff),
            fg: Color::hex(0x18181b),
            close_hover_bg: Color::hex(0xc42b1c),
            close_active_bg: Color::hex(0x9e1e14),
            close_icon: Color::hex(0x1f1f1f),
            close_icon_hover: Color::hex(0xffffff),
        },
        toolbar: ToolbarStyle {
            height: 35.0,
            pad_x: 6.0,
            gap: 2.0,
            bg: Color::hex(0xf5f5f5),
            separator_width: 1.0,
            separator_height: 16.0,
            separator_color: t.border,
            separator_gap: 4.0,
            button_width: 26.0,
            button_height: 24.0,
            button_radius: 4.0,
            button_hover_bg: Color::hex(0xeef2f7),
            button_hover_border: Color::hex(0xd6dce5),
            button_checked_bg: Color::hex(0xdbeafe),
            button_checked_border: Color::hex(0x7bb6f0),
            icon_physical: 16.0,
        },
        tabs: TabsStyle {
            bar_bg: Color::hex(0xf0f0f0),
            bar_height: 31.0,
            bar_pad_x: 6.0,
            gap: 2.0,
            idle_bg: Color::hex(0xeeeeee),
            idle_border: Color::hex(0xa6a6a6),
            idle_text: Color::hex(0x1f1f1f),
            hover_bg: Color::hex(0xf7f7f7),
            hover_border: Color::hex(0xa6a6a6),
            active_bg: Color::hex(0xffffff),
            active_border: Color::hex(0x8a8a8a),
            active_text: Color::hex(0x18181b),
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
            bg: Color::hex(0xf4f4f5),
            outer_bg: Color::hex(0xf4f4f5),
            box_border: Color::hex(0x000000),
            active_bg: Color::hex(0xdbeafe),
            active_fg: Color::hex(0x005a9e),
            hover_bg: Color::hex(0xe6e8ec),
            text: t.foreground,
            muted_text: Color::hex(0x9ca3af),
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
            bg: Color::hex(0xf0f0f0),
            fg: t.foreground,
            summary_size: 11.0,
            icon_gap: 2.0,
            icon_color: t.foreground,
            icon_active_color: t.accent,
            icon_active_bg: Color::hex(0xdbeafe),
            icon_active_border: Some(Color::hex(0x0078d4)),
            icon_hover_bg: Color::hex(0xe9e9eb),
            icon_box: 24.0,
            icon_box_radius: 6.0,
            icon_size: 13.0,
            divider_color: transparent(&t),
            divider_height: 1.0,
        },
        properties: PropertiesStyle {
            card_bg: Color::hex(0xf7f7f7),
            card_border: Color::hex(0xcfcfcf),
            icon_size: 48.0,
            icon_in_physical_pixels: false,
        },
    }
}

pub fn spec(dark: bool) -> ThemeSpec {
    let t = theme(dark);
    let mut spec = base_spec(t);
    if dark {
        spec.titlebar = TitleBarStyle {
            bg: t.surface,
            fg: t.foreground,
            close_icon: t.foreground,
            ..spec.titlebar
        };
        spec.toolbar = ToolbarStyle {
            bg: t.background,
            button_hover_bg: t.muted,
            button_hover_border: t.border_strong,
            button_checked_bg: Color::hex(0x1e3a5f),
            button_checked_border: t.accent,
            ..spec.toolbar
        };
        spec.tabs = TabsStyle {
            bar_bg: t.background,
            bar_height: 31.0,
            bar_pad_x: 6.0,
            gap: 2.0,
            idle_bg: Color::hex(0x383838),
            idle_border: Color::hex(0x5a5a5a),
            idle_text: Color::hex(0xc9c9c9),
            hover_bg: Color::hex(0x424242),
            hover_border: Color::hex(0x5a5a5a),
            active_bg: Color::hex(0x2b2b2b),
            active_border: Color::hex(0x6b6b6b),
            active_text: t.foreground,
            idle_height: 25.0,
            active_height: 26.0,
            pad_x_idle: 11.0,
            pad_x_active: 11.0,
            font_size: 12.0,
            active_weight: FontWeight::NORMAL,
            radius: 2.0,
            shadow_alpha: 0.0,
        };
        spec.statusbar = StatusbarStyle {
            bg: t.muted,
            icon_active_bg: Color::hex(0x1e3a5f),
            icon_active_border: Some(t.accent),
            icon_hover_bg: Color::hex(0x34373d),
            ..spec.statusbar
        };
        spec.properties = PropertiesStyle {
            card_bg: Color::hex(0x27272a),
            card_border: Color::hex(0x46464e),
            ..spec.properties
        };
    } else {
        spec.tabs = TabsStyle {
            bar_bg: Color::hex(0xf0f0f0),
            bar_height: 31.0,
            bar_pad_x: 6.0,
            gap: 2.0,
            idle_bg: Color::hex(0xe7e7e7),
            idle_border: Color::hex(0xb8bec6),
            idle_text: Color::hex(0x333333),
            hover_bg: Color::hex(0xefefef),
            hover_border: Color::hex(0xb8bec6),
            active_bg: Color::hex(0xffffff),
            active_border: Color::hex(0xaeb4bc),
            active_text: Color::hex(0x111111),
            idle_height: 25.0,
            active_height: 26.0,
            pad_x_idle: 11.0,
            pad_x_active: 11.0,
            font_size: 12.0,
            active_weight: FontWeight::NORMAL,
            radius: 2.0,
            shadow_alpha: 0.0,
        };
    }
    let idle = t.muted;
    let outer = idle.mix(t.surface, 0.5);
    spec.sidebar = SidebarStyle {
        boxed: true,
        divider: false,
        width: 140.0,
        pad_y: 0.0,
        pad_x: 0.0,
        gap: 0.0,
        item_height: 29.0,
        item_px: 6.0,
        item_radius: 0.0,
        font_size: 13.0,
        active_weight: FontWeight::SEMIBOLD,
        bg: idle,
        outer_bg: outer,
        box_border: t.border_strong.mix(t.muted_foreground, 0.3),
        active_bg: t.surface,
        active_fg: t.accent,
        hover_bg: idle.mix(t.surface, 0.5),
        text: t.foreground,
        muted_text: t.muted_foreground,
    };
    spec
}

#[cfg(test)]
mod tests {
    #[test]
    fn dark_tabs_keep_classic_geometry() {
        let light = super::spec(false).tabs;
        let dark = super::spec(true).tabs;
        assert_eq!(dark.radius, light.radius);
        assert_eq!(dark.idle_height, light.idle_height);
        assert_eq!(dark.active_height, light.active_height);
        assert_eq!(dark.pad_x_idle, light.pad_x_idle);
        assert_eq!(dark.pad_x_active, light.pad_x_active);
        assert_eq!(dark.font_size, light.font_size);
        assert_eq!(dark.shadow_alpha, light.shadow_alpha);
        assert_eq!(dark.radius, 2.0);
        assert_eq!(dark.shadow_alpha, 0.0);
    }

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
