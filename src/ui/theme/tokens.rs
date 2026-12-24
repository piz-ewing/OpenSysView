use cpui::{Color, FontWeight};

#[derive(Clone, Copy)]
pub struct TitleBarStyle {
    pub height: f32,
    pub pad_left: f32,
    pub close_width: f32,
    pub title_size: f32,
    pub bg: Color,
    pub fg: Color,
    pub close_hover_bg: Color,
    pub close_active_bg: Color,
    pub close_icon: Color,
    pub close_icon_hover: Color,
}

#[derive(Clone, Copy)]
pub struct ToolbarStyle {
    pub height: f32,
    pub pad_x: f32,
    pub gap: f32,
    pub bg: Color,
    pub separator_width: f32,
    pub separator_height: f32,
    pub separator_color: Color,
    pub separator_gap: f32,
    pub button_width: f32,
    pub button_height: f32,
    pub button_radius: f32,
    pub button_hover_bg: Color,
    pub button_hover_border: Color,
    pub button_checked_bg: Color,
    pub button_checked_border: Color,
    pub icon_physical: f32,
}

#[derive(Clone, Copy)]
pub struct TabsStyle {
    pub bar_bg: Color,
    pub bar_height: f32,
    pub bar_pad_x: f32,
    pub gap: f32,
    pub idle_bg: Color,
    pub idle_border: Color,
    pub idle_text: Color,
    pub hover_bg: Color,
    pub hover_border: Color,
    pub active_bg: Color,
    pub active_border: Color,
    pub active_text: Color,
    pub idle_height: f32,
    pub active_height: f32,
    pub pad_x_idle: f32,
    pub pad_x_active: f32,
    pub font_size: f32,
    pub active_weight: FontWeight,
    pub radius: f32,
    pub shadow_alpha: f32,
}

#[derive(Clone, Copy)]
pub struct SidebarStyle {
    pub boxed: bool,
    pub divider: bool,
    pub width: f32,
    pub pad_y: f32,
    pub pad_x: f32,
    pub gap: f32,
    pub item_height: f32,
    pub item_px: f32,
    pub item_radius: f32,
    pub font_size: f32,
    pub active_weight: FontWeight,
    pub bg: Color,
    pub outer_bg: Color,
    pub box_border: Color,
    pub active_bg: Color,
    pub active_fg: Color,
    pub hover_bg: Color,
    pub text: Color,
    pub muted_text: Color,
}

#[derive(Clone, Copy)]
pub struct GridStyle {
    pub area_pad_x: f32,
    pub area_pad_y: f32,
    pub row_gap: f32,
    pub col_gap: f32,
    pub fixed_width: Option<f32>,
    pub button_height: f32,
    pub button_px: f32,
    pub button_gap: f32,
    pub button_radius: f32,
    pub bg: Color,
    pub border: Color,
    pub text: Color,
    pub hover_bg: Color,
    pub hover_border: Color,
    pub font_size: f32,
    pub icon_physical: Option<f32>,
}

#[derive(Clone, Copy)]
pub struct FooterStyle {
    pub height: f32,
    pub pad_x: f32,
    pub gap: f32,
    pub percent_width: f32,
    pub percent_size: f32,
    pub percent_color: Color,
    pub boxed_buttons: bool,
    pub button_height: f32,
    pub button_pad_x: f32,
    pub button_radius: f32,
    pub button_bg: Color,
    pub button_border: Color,
    pub button_text: Color,
    pub button_hover_bg: Color,
    pub button_hover_border: Color,
    pub button_disabled_bg: Color,
    pub button_disabled_border: Color,
    pub button_disabled_text: Color,
}

#[derive(Clone, Copy)]
pub struct StatusbarStyle {
    pub height: f32,
    pub pad_x: f32,
    pub gap: f32,
    pub top_line: Option<Color>,
    pub bg: Color,
    pub fg: Color,
    pub summary_size: f32,
    pub icon_gap: f32,
    pub icon_color: Color,
    pub icon_active_color: Color,
    pub icon_active_bg: Color,
    pub icon_active_border: Option<Color>,
    pub icon_hover_bg: Color,
    pub icon_box: f32,
    pub icon_box_radius: f32,
    pub icon_size: f32,
    pub divider_color: Color,
    pub divider_height: f32,
}

#[derive(Clone, Copy)]
pub struct PropertiesStyle {
    pub card_bg: Color,
    pub card_border: Color,
    pub icon_size: f32,
    pub icon_in_physical_pixels: bool,
}

#[derive(Clone, Copy)]
pub struct ThemeSpec {
    pub titlebar: TitleBarStyle,
    pub toolbar: ToolbarStyle,
    pub tabs: TabsStyle,
    pub sidebar: SidebarStyle,
    pub grid: GridStyle,
    pub footer: FooterStyle,
    pub statusbar: StatusbarStyle,
    pub properties: PropertiesStyle,
}
