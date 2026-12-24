use super::tokens::*;
use cpui::{Color, FontWeight, Theme};

pub fn theme(dark: bool) -> Theme {
    if dark {
        let mut t = Theme::dark();
        t.background = Color::hex(0x10151c);
        t.foreground = Color::hex(0xe6edf3);
        t.surface = Color::hex(0x1b222c);
        t.muted = Color::hex(0x161c24);
        t.muted_foreground = Color::hex(0xa3b0c0);
        t.border = Color::hex(0x2d3642);
        t.border_strong = Color::hex(0x465263);
        t.accent = Color::hex(0xb8c4cf);
        t.accent_hover = Color::hex(0xcbd5de);
        t.accent_active = Color::hex(0x9eabb8);
        t.accent_foreground = Color::hex(0x0c1218);
        t.secondary = Color::hex(0x2f3a48);
        t.secondary_foreground = Color::hex(0xe6edf3);
        t.ring = t.accent.alpha(0.30);
        t.selection = t.accent.alpha(0.24);
        t.disabled_opacity = 0.68;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    } else {
        let mut t = Theme::light();
        t.background = Color::hex(0xf3f5f8);
        t.foreground = Color::hex(0x1f2937);
        t.surface = Color::hex(0xffffff);
        t.muted = Color::hex(0xf5f6f8);
        t.muted_foreground = Color::hex(0x4b5563);
        t.border = Color::hex(0xe5e7eb);
        t.border_strong = Color::hex(0xc6cdd6);
        t.accent = Color::hex(0x475569);
        t.accent_hover = Color::hex(0x3b4858);
        t.accent_active = Color::hex(0x2f3a47);
        t.accent_foreground = Color::hex(0xffffff);
        t.secondary = Color::hex(0xe9edf3);
        t.secondary_foreground = Color::hex(0x1f2937);
        t.ring = t.accent.alpha(0.26);
        t.selection = t.accent.alpha(0.18);
        t.disabled_opacity = 0.68;
        t.font_size = 12.0;
        t.font_size_sm = 11.5;
        t
    }
}

fn common_spec(_t: Theme) -> ThemeSpec {
    ThemeSpec {
        titlebar: TitleBarStyle {
            height: 32.0,
            pad_left: 10.0,
            close_width: 44.0,
            title_size: 12.0,
            bg: Color::hex(0xffffff),
            fg: Color::hex(0x1f2937),
            close_hover_bg: Color::hex(0xe81123),
            close_active_bg: Color::hex(0xc42b1c),
            close_icon: Color::hex(0x374151),
            close_icon_hover: Color::hex(0xffffff),
        },
        toolbar: ToolbarStyle {
            height: 34.0,
            pad_x: 8.0,
            gap: 2.0,
            bg: Color::hex(0xfafbfc),
            separator_width: 1.0,
            separator_height: 18.0,
            separator_color: Color::hex(0xe2e6ec),
            separator_gap: 6.0,
            button_width: 28.0,
            button_height: 26.0,
            button_radius: 4.0,
            button_hover_bg: Color::hex(0xeef1f5),
            button_hover_border: Color::hex(0xd8dee6),
            button_checked_bg: Color::hex(0xe2e8ef),
            button_checked_border: Color::hex(0x94a3b3),
            icon_physical: 18.0,
        },
        tabs: TabsStyle {
            bar_bg: Color::hex(0xf3f5f8),
            bar_height: 33.0,
            bar_pad_x: 8.0,
            gap: 3.0,
            idle_bg: Color::hex(0xeceff3),
            idle_border: Color::hex(0xd8dce2),
            idle_text: Color::hex(0x4b5563),
            hover_bg: Color::hex(0xe5e9ef),
            hover_border: Color::hex(0xc4cbd4),
            active_bg: Color::hex(0xffffff),
            active_border: Color::hex(0xc6cdd6),
            active_text: Color::hex(0x111827),
            idle_height: 26.0,
            active_height: 28.0,
            pad_x_idle: 12.0,
            pad_x_active: 13.0,
            font_size: 12.0,
            active_weight: FontWeight::MEDIUM,
            radius: 4.0,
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
            bg: Color::hex(0xf5f6f8),
            outer_bg: Color::hex(0xf5f6f8),
            box_border: Color::hex(0x000000),
            active_bg: Color::hex(0xe2e8ef),
            active_fg: Color::hex(0x475569),
            hover_bg: Color::hex(0xeaecef),
            text: Color::hex(0x262a30),
            muted_text: Color::hex(0x9ca3af),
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
            button_radius: 4.0,
            bg: Color::hex(0xffffff),
            border: Color::hex(0xdde2e7),
            text: Color::hex(0x1f2937),
            hover_bg: Color::hex(0xf1f4f7),
            hover_border: Color::hex(0x94a3b3),
            font_size: 12.0,
            icon_physical: Some(16.0),
        },
        footer: FooterStyle {
            height: 40.0,
            pad_x: 12.0,
            gap: 10.0,
            percent_width: 48.0,
            percent_size: 12.0,
            percent_color: Color::hex(0x4b5563),
            boxed_buttons: true,
            button_height: 26.0,
            button_pad_x: 10.0,
            button_radius: 4.0,
            button_bg: Color::hex(0xfafbfd),
            button_border: Color::hex(0xd5dae0),
            button_text: Color::hex(0x1f2937),
            button_hover_bg: Color::hex(0xf0f3f7),
            button_hover_border: Color::hex(0xbcc4ce),
            button_disabled_bg: Color::hex(0xf8f9fa),
            button_disabled_border: Color::hex(0xe5e7eb),
            button_disabled_text: Color::hex(0x9ca3af),
        },
        statusbar: StatusbarStyle {
            height: 26.0,
            pad_x: 10.0,
            gap: 10.0,
            top_line: Some(Color::hex(0xe5e7eb)),
            bg: Color::hex(0xffffff),
            fg: Color::hex(0x374151),
            summary_size: 11.5,
            icon_gap: 2.0,
            icon_color: Color::hex(0x4b5563),
            icon_active_color: Color::hex(0x475569),
            icon_active_bg: Color::hex(0xe2e8ef),
            icon_active_border: None,
            icon_hover_bg: Color::hex(0xf1f3f5),
            icon_box: 18.0,
            icon_box_radius: 3.0,
            icon_size: 12.0,
            divider_color: Color::hex(0xd8dce2),
            divider_height: 13.0,
        },
        properties: PropertiesStyle {
            card_bg: Color::hex(0xfafbfd),
            card_border: Color::hex(0xe1e5eb),
            icon_size: 32.0,
            icon_in_physical_pixels: true,
        },
    }
}

pub fn spec(dark: bool) -> ThemeSpec {
    let t = theme(dark);
    let base = common_spec(t);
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
            bg: t.surface,
            separator_color: t.border,
            button_hover_bg: t.muted,
            button_hover_border: t.border_strong,
            button_checked_bg: Color::hex(0x2a3440),
            button_checked_border: t.accent,
            ..base.toolbar
        },
        tabs: TabsStyle {
            bar_bg: Color::hex(0x171d25),
            idle_bg: Color::hex(0x222a34),
            idle_border: Color::hex(0x34404e),
            idle_text: Color::hex(0xaab5c3),
            hover_bg: Color::hex(0x2a3440),
            hover_border: Color::hex(0x4a5664),
            active_bg: t.surface,
            active_border: Color::hex(0x4e5c6b),
            active_text: Color::hex(0xf0f4f8),
            ..base.tabs
        },
        sidebar: SidebarStyle {
            bg: Color::hex(0x161c24),
            outer_bg: Color::hex(0x161c24),
            active_bg: Color::hex(0x2a3440),
            active_fg: Color::hex(0xd0dae3),
            hover_bg: Color::hex(0x222b36),
            text: t.foreground,
            muted_text: Color::hex(0x7f8a99),
            ..base.sidebar
        },
        grid: GridStyle {
            bg: t.surface,
            border: Color::hex(0x33404f),
            text: t.foreground,
            hover_bg: Color::hex(0x222c37),
            hover_border: t.accent,
            ..base.grid
        },
        footer: FooterStyle {
            percent_color: Color::hex(0x9aa7b6),
            button_bg: t.secondary,
            button_border: t.border_strong,
            button_text: t.foreground,
            button_hover_bg: t.muted,
            button_hover_border: Color::hex(0x5c6b7e),
            button_disabled_bg: t.muted,
            button_disabled_border: t.border,
            button_disabled_text: t.muted_foreground,
            ..base.footer
        },
        statusbar: StatusbarStyle {
            top_line: Some(t.border),
            bg: t.surface,
            fg: Color::hex(0xc6d0dc),
            icon_color: Color::hex(0x9aa7b6),
            icon_active_color: t.accent,
            icon_active_bg: Color::hex(0x2a3440),
            icon_hover_bg: t.muted,
            divider_color: t.border_strong,
            ..base.statusbar
        },
        properties: PropertiesStyle {
            card_bg: t.secondary,
            card_border: t.border_strong,
            ..base.properties
        },
    }
}
