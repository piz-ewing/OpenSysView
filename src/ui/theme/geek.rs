use super::tokens::*;
use cpui::{Color, FontWeight, Theme};

// 极客：石墨灰 + 低饱和青绿，独立于经典/工装的实现，只共享 tokens.rs 类型。
// 目标气质：克制的工程工具、低圆角、无阴影、强调色只用于交互与状态。

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        t.background = Color::hex(0x0f1417);
        t.foreground = Color::hex(0xe2ecee);
        t.surface = Color::hex(0x171d22);
        t.muted = Color::hex(0x1c242a);
        t.muted_foreground = Color::hex(0x8fa3a8);
        t.border = Color::hex(0x28343a);
        t.border_strong = Color::hex(0x3c4c54);
        t.accent = Color::hex(0x43c7b8);
        t.accent_hover = Color::hex(0x5bd6c7);
        t.accent_active = Color::hex(0x33b0a2);
        t.accent_foreground = Color::hex(0x071614);
        t.secondary = Color::hex(0x1d272d);
        t.secondary_foreground = Color::hex(0xdfeaec);
        t.danger = Color::hex(0xff6b6b);
        t.danger_hover = Color::hex(0xff8585);
        t.danger_active = Color::hex(0xe25555);
        t.danger_foreground = Color::hex(0x1a0606);
        t.success = Color::hex(0x5bd6a4);
        t.success_foreground = Color::hex(0x04150d);
        t.warning = Color::hex(0xe0b25c);
        t.warning_foreground = Color::hex(0x1c1204);
        t.ring = t.accent.alpha(0.30);
        t.selection = t.accent.alpha(0.24);
        t.disabled_opacity = 0.60;
        t.font_size = 12.0;
        t.font_size_sm = 11.0;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xeef1f2);
        t.foreground = Color::hex(0x182024);
        t.surface = Color::hex(0xffffff);
        t.muted = Color::hex(0xf2f5f6);
        t.muted_foreground = Color::hex(0x56676d);
        t.border = Color::hex(0xd8e0e3);
        t.border_strong = Color::hex(0xb9c6cb);
        t.accent = Color::hex(0x0f766e);
        t.accent_hover = Color::hex(0x0c655e);
        t.accent_active = Color::hex(0x0a544e);
        t.accent_foreground = Color::hex(0xffffff);
        t.secondary = Color::hex(0xe4eaec);
        t.secondary_foreground = Color::hex(0x182024);
        t.danger = Color::hex(0xc83232);
        t.danger_hover = Color::hex(0xad2929);
        t.danger_active = Color::hex(0x922222);
        t.danger_foreground = Color::hex(0xffffff);
        t.success = Color::hex(0x16855f);
        t.success_foreground = Color::hex(0xffffff);
        t.warning = Color::hex(0xa16207);
        t.warning_foreground = Color::hex(0xffffff);
        t.ring = t.accent.alpha(0.24);
        t.selection = t.accent.alpha(0.16);
        t.disabled_opacity = 0.62;
        t.font_size = 12.0;
        t.font_size_sm = 11.0;
        t
    }
}

pub fn spec(dark: bool) -> ThemeSpec {
    let t = theme(dark);
    let accent_soft = t.accent.alpha(if dark { 0.16 } else { 0.11 });
    let idle_hover = if dark {
        Color::hex(0x222c32)
    } else {
        Color::hex(0xe8eef0)
    };
    let active_bg = if dark {
        Color::hex(0x1f2b2e)
    } else {
        Color::hex(0xffffff)
    };
    let titlebar_bg = if dark {
        Color::hex(0x141a1e)
    } else {
        Color::hex(0xffffff)
    };
    let toolbar_bg = if dark {
        Color::hex(0x12181c)
    } else {
        Color::hex(0xf7f9fa)
    };
    let statusbar_bg = if dark {
        Color::hex(0x12181c)
    } else {
        Color::hex(0xf2f5f6)
    };
    ThemeSpec {
        titlebar: TitleBarStyle {
            height: 32.0,
            pad_left: 10.0,
            close_width: 44.0,
            title_size: 12.0,
            bg: titlebar_bg,
            fg: t.foreground,
            close_hover_bg: Color::hex(0xc42b1c),
            close_active_bg: Color::hex(0x9e1e14),
            close_icon: t.foreground,
            close_icon_hover: Color::hex(0xffffff),
        },
        toolbar: ToolbarStyle {
            height: 34.0,
            pad_x: 8.0,
            gap: 2.0,
            bg: toolbar_bg,
            separator_width: 1.0,
            separator_height: 16.0,
            separator_color: t.border,
            separator_gap: 6.0,
            button_width: 28.0,
            button_height: 25.0,
            button_radius: 2.0,
            button_hover_bg: t.muted,
            button_hover_border: t.border_strong,
            button_checked_bg: accent_soft,
            button_checked_border: t.accent,
            icon_physical: 17.0,
        },
        tabs: TabsStyle {
            bar_bg: t.background,
            bar_height: 32.0,
            bar_pad_x: 8.0,
            gap: 2.0,
            idle_bg: t.muted,
            idle_border: t.border,
            idle_text: t.muted_foreground,
            hover_bg: idle_hover,
            hover_border: t.border_strong,
            active_bg,
            active_border: t.accent,
            active_text: t.foreground,
            idle_height: 26.0,
            active_height: 27.0,
            pad_x_idle: 11.0,
            pad_x_active: 12.0,
            font_size: 12.0,
            active_weight: FontWeight::SEMIBOLD,
            radius: 2.0,
            shadow_alpha: 0.0,
        },
        sidebar: SidebarStyle {
            boxed: false,
            divider: true,
            width: 160.0,
            pad_y: 6.0,
            pad_x: 8.0,
            gap: 2.0,
            item_height: 29.0,
            item_px: 10.0,
            item_radius: 2.0,
            font_size: 12.0,
            active_weight: FontWeight::SEMIBOLD,
            bg: t.background,
            outer_bg: t.background,
            box_border: t.border,
            active_bg: accent_soft,
            active_fg: t.accent,
            hover_bg: idle_hover,
            text: t.foreground,
            muted_text: t.muted_foreground,
        },
        grid: GridStyle {
            area_pad_x: 12.0,
            area_pad_y: 12.0,
            row_gap: 8.0,
            col_gap: 10.0,
            fixed_width: Some(134.0),
            button_height: 28.0,
            button_px: 8.0,
            button_gap: 6.0,
            button_radius: 2.0,
            bg: t.surface,
            border: t.border,
            text: t.foreground,
            hover_bg: t.muted,
            hover_border: t.accent,
            font_size: 12.0,
            icon_physical: Some(16.0),
        },
        footer: FooterStyle {
            height: 36.0,
            pad_x: 10.0,
            gap: 8.0,
            percent_width: 48.0,
            percent_size: 11.0,
            percent_color: t.muted_foreground,
            boxed_buttons: true,
            button_height: 24.0,
            button_pad_x: 9.0,
            button_radius: 2.0,
            button_bg: t.surface,
            button_border: t.border,
            button_text: t.foreground,
            button_hover_bg: t.muted,
            button_hover_border: t.border_strong,
            button_disabled_bg: t.muted,
            button_disabled_border: t.border,
            button_disabled_text: t.muted_foreground,
        },
        statusbar: StatusbarStyle {
            height: 28.0,
            pad_x: 10.0,
            gap: 10.0,
            top_line: Some(t.border),
            bg: statusbar_bg,
            fg: t.muted_foreground,
            summary_size: 11.0,
            icon_gap: 2.0,
            icon_color: t.muted_foreground,
            icon_active_color: t.accent,
            icon_active_bg: accent_soft,
            icon_active_border: Some(t.accent),
            icon_hover_bg: t.muted,
            icon_box: 22.0,
            icon_box_radius: 2.0,
            icon_size: 13.0,
            divider_color: t.border,
            divider_height: 12.0,
        },
        properties: PropertiesStyle {
            card_bg: t.surface,
            card_border: t.border,
            icon_size: 40.0,
            icon_in_physical_pixels: false,
        },
    }
}

#[cfg(test)]
mod tests {
    use cpui::Color;

    #[test]
    fn dark_spec_uses_graphite_palette_without_light_leaks() {
        let light = super::spec(false);
        let dark = super::spec(true);
        let theme = super::theme(true);
        assert_eq!(theme.background, Color::hex(0x0f1417));
        assert_ne!(dark.titlebar.bg, light.titlebar.bg);
        assert_ne!(dark.tabs.bar_bg, light.tabs.bar_bg);
        assert_eq!(dark.tabs.radius, 2.0);
        assert_eq!(dark.tabs.shadow_alpha, 0.0);
        assert_eq!(dark.toolbar.button_radius, 2.0);
        assert_eq!(dark.grid.button_radius, 2.0);
        assert_ne!(dark.sidebar.bg, light.sidebar.bg);
    }
}
